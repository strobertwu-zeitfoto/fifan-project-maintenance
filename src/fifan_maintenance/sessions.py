"""Bounded, explicit record views and lock-protected recovery orchestration.

A session is a user-selected ordered list of evidence, never a project ledger.
Only summaries and fingerprints leave this module; recorded bodies stay private.
"""
from __future__ import annotations

import stat
import sys
from pathlib import Path, PurePosixPath

from . import changes as c
from .inventory import excluded
from .platform_io import os
from .project import relative_parts, strict_json

MAX_RECORDS = 1000
MAX_TOTAL = 64 * 1024 * 1024


def _external(root, path):
    path = Path(path).absolute()
    if '..' in path.parts:
        raise ValueError('session material must be canonical and outside project')
    from .project import require_external
    require_external(root, path)
    if sys.platform == 'win32':
        os.validate_path(path)
    else:
        for item in (path, *path.parents):
            if item.is_symlink():
                raise ValueError('symlink session material')
    return path


def _load(root, path, budget, *, private=False):
    path = _external(root, path)
    raw, _ = c._read(path.parent, path.name, {'max_file_bytes': c.MAX_BYTES}, private=private)
    budget[0] += len(raw)
    budget[1] += 1
    if budget[0] > budget[2] or budget[1] > budget[3]:
        raise ValueError('session material budget exceeded')
    try:
        data = strict_json(raw)
    except (ValueError, UnicodeError) as exc:
        raise ValueError('invalid session JSON') from exc
    if not isinstance(data, dict):
        raise ValueError('session material must be an object')
    return data, c._hash(raw), path


def _reference(root, ref, budget, *, private=False):
    if isinstance(ref, str):
        ref = {'path': ref}
    if not isinstance(ref, dict) or set(ref) - {'path', 'sha256'} or 'path' not in ref:
        raise ValueError('invalid session reference')
    if not isinstance(ref['path'], str) or not Path(ref['path']).is_absolute():
        raise ValueError('session references require absolute paths')
    data, sha, path = _load(root, ref['path'], budget, private=private)
    if 'sha256' in ref and ref['sha256'] != sha:
        raise ValueError('session reference fingerprint mismatch')
    return data, {'path': str(path), 'sha256': sha}


def _session(root, config, session_path):
    root = c._root(root)
    budget = [0, 0, MAX_TOTAL, MAX_RECORDS + 1]
    manifest, sha, path = _load(root, session_path, budget, private=True)
    if (set(manifest) - {'schema_version', 'root', 'journals', 'reports', 'profiles'}
            or manifest.get('schema_version') != 1 or manifest.get('root') != str(root)):
        raise ValueError('session scope/schema mismatch')
    journals = manifest.get('journals')
    if not isinstance(journals, list) or not 1 <= len(journals) <= MAX_RECORDS:
        raise ValueError('session requires an explicit ordered journal list')
    records, refs, seen = [], [], set()
    for entry in journals:
        record, ref = _reference(root, entry, budget, private=True)
        c._reject_cleanup_material(record)
        if _is_directory_material(record):
            from .diagnostics import DiagnosticError
            raise DiagnosticError('DIRECTORY_FORMAT_UNSUPPORTED', 'Use the explicit directory recovery commands')
        try:
            c._validate_record(root, record, config)
        except (KeyError, TypeError, UnicodeError) as exc:
            raise ValueError('invalid session journal') from exc
        if ref['path'] != record['journal_path'] or ref['path'] in seen:
            raise ValueError('duplicate or relocated session journal')
        seen.add(ref['path'])
        refs.append(ref)
        records.append(record)
    optional = {}
    for key in ('reports', 'profiles'):
        entries = manifest.get(key, [])
        if not isinstance(entries, list):
            raise ValueError('invalid session reference list')
        optional[key] = []
        for entry in entries:
            wrapper_root = None
            if key == 'profiles' and isinstance(entry, dict) and 'root' in entry:
                wrapper_root = entry['root']
                entry = {k: v for k, v in entry.items() if k != 'root'}
            data, ref = _reference(root, entry, budget)
            bound = data.get('root', data.get('project_root'))
            if key == 'profiles' and wrapper_root is not None:
                if wrapper_root != str(root) or (bound is not None and bound != str(root)):
                    raise ValueError('session profile project binding mismatch')
                from .scope import task_config
                task_config(root, config, profile=Path(ref['path']))
                # Bind the data-only validator's second read to the selected file.
                _, checked_sha, _ = _load(root, ref['path'], budget)
                if checked_sha != ref['sha256']:
                    raise ValueError('session profile changed during validation')
                ref['root'] = wrapper_root
            elif bound != str(root):
                raise ValueError('session reference project binding unknown/mismatched')
            optional[key].append(ref)
    return root, records, {'path': str(path), 'sha256': sha, 'journals': refs, **optional}


def _effects(record):
    before, after = {}, {}
    for op in record['plan']['operations']:
        kind = c._kind(op)
        source = (op['before_sha256'], op['mode'])
        before[op['path']] = source
        if kind == 'replace':
            after[op['path']] = (op['after_sha256'], op['mode'])
        else:
            before[op['destination']] = None
            after[op['destination']] = (op['after_sha256'], op['mode'])
            if kind == 'move':
                after[op['path']] = None
    for evidence in record['plan'].get('guard_evidence', []):
        before[evidence['path']] = (evidence['before_file_sha256'], evidence['source_mode'])
        after.setdefault(evidence['path'], (evidence['after_file_sha256'], evidence['source_mode']))
    # Unchanged snapshot sources are read dependencies too.
    for rel, value in before.items():
        after.setdefault(rel, value)
    return before, after


def _chain(records):
    latest, dependencies, final, seen_ids = {}, [], {}, set()
    for index, record in enumerate(records):
        identity = record['plan']['operation_id']
        if identity in seen_ids:
            raise ValueError('duplicate session operation')
        seen_ids.add(identity)
        before, after = _effects(record)
        parents = set()
        for rel, value in before.items():
            if rel in latest:
                if latest[rel][1] != value:
                    raise ValueError('session chain broken, forked or out of order')
                parents.add(latest[rel][0])
        for rel, value in after.items():
            latest[rel] = index, value
        if record['status'] != 'recovered':
            for op_index in record['completed']:
                if op_index in record['restored']:
                    continue
                op = record['plan']['operations'][op_index]
                targets = [op['path']] if c._kind(op) == 'replace' else [op['destination']]
                if c._kind(op) == 'move':
                    targets.append(op['path'])
                for rel in targets:
                    final[rel] = index
        dependencies.append({'journal': index, 'depends_on': sorted(parents)})
    return dependencies, final


class _View:
    """Read only fingerprints, then simulate reverse transitions in memory."""
    def __init__(self, root, config):
        self.root, self.config, self.values, self.identities = root, config, {}, {}
        self.live_paths = {}
        self.restored_children = {}

    def set_file(self, rel, value):
        self.values[rel] = value
        parent, _, name = rel.rpartition('/')
        present = self.restored_children.setdefault(parent, set())
        if value is None:
            present.discard(name)
        else:
            present.add(name)

    def cleanup_directory(self, directory, namespace_paths):
        rel = directory['path']
        if c._missing(self.root, rel):
            return False
        with c._parent(self.root, rel) as (parent_fd, name):
            st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            owner = directory['device'], directory['inode']
            if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != owner:
                raise ValueError('session created directory ownership changed')
            # Inspect children only where releasing the directory could affect
            # a file or a move's required parent later in reverse simulation.
            scan = rel in namespace_paths or any(str(p) in namespace_paths for p in PurePosixPath(rel).parents)
            if scan or sys.platform == 'win32':
                with c._owned_directory(parent_fd, name, owner) as fd:
                    if scan:
                        with os.scandir(fd) as entries:
                            if not self.restored_children.get(rel) and all(
                                    self.values.get(rel + '/' + entry.name, True) is None for entry in entries):
                                self.set_file(rel, None)
        return True

    def get(self, rel):
        if rel not in self.values:
            c._relative(rel, self.config)
            if c._missing(self.root, rel):
                self.values[rel] = None
            else:
                with c._read_source(self.root, rel, self.config) as (_, _, _, st, data):
                    self.values[rel] = c._hash(data), stat.S_IMODE(st.st_mode)
                    self.identities[rel] = c._entity(st)
                    self.live_paths[rel] = rel
        return self.values[rel]

    def state(self, op, owner, move_owner):
        kind = c._kind(op)
        before = op['before_sha256'], op['mode']
        if kind == 'snapshot':
            dest = self.get(op['destination'])
            if dest is None:
                return 'before'
            if (dest == (op['after_sha256'], op['mode']) and owner is not None
                    and self.identities.get(op['destination']) == (owner['device'], owner['inode'])):
                if sys.platform == 'win32':
                    with c._parent(self.root, self.live_paths[op['destination']]) as (fd, name):
                        c._inspect_snapshot_entry(fd, name, owner)
                return 'after'
        elif kind == 'replace':
            source = self.get(op['path'])
            if source == before == (op['after_sha256'], op['mode']):
                return 'both'
            if source == before:
                return 'before'
            if source == (op['after_sha256'], op['mode']):
                return 'after'
        else:
            source, dest = self.get(op['path']), self.get(op['destination'])
            source_identity = self.identities.get(op['path'])
            dest_identity = self.identities.get(op['destination'])
            if source == before and dest is None:
                if move_owner is None or source_identity == move_owner:
                    return 'before'
            if dest == before and move_owner is None:
                raise ValueError('legacy move has no recorded ownership')
            if source is None and dest == before and dest_identity == move_owner:
                return 'after'
            if source == before and dest == before and source_identity == dest_identity == move_owner:
                return 'linked'
        raise ValueError('session current state drift or ownership changed')


def _simulate(root, records, config, *, terminal=False):
    view, steps, baseline = _View(root, config), [], {}
    first_reverted_write = {}
    for number, record in enumerate(records):
        for rel, value in _effects(record)[0].items():
            baseline.setdefault(rel, value)
        for index in record['restored']:
            op = record['plan']['operations'][index]
            kind = c._kind(op)
            if kind == 'move' or kind == 'replace' and op['before_sha256'] != op['after_sha256']:
                first_reverted_write.setdefault(op['path'], number)
            if kind in {'move', 'snapshot'}:
                first_reverted_write.setdefault(op['destination'], number)
    namespace_paths = set(baseline)
    for record in records:
        for op in record['plan']['operations']:
            if c._kind(op) == 'move':
                namespace_paths.update(str(p) for p in PurePosixPath(op['path']).parents if p != PurePosixPath('.'))
    pending_move_sources = set()
    for number in reversed(range(len(records))):
        record = records[number]
        ops = record['plan']['operations']
        if record['status'] == 'recovered':
            for index in record['restored']:
                owner = c._move_owner(record, index)
                source = ops[index]['path']
                # Earlier completed recovery may have moved, removed or rewritten
                # the source after this undo. Its terminal constraint takes over.
                if owner is not None and first_reverted_write[source] == number:
                    expected = ops[index]['before_sha256'], ops[index]['mode']
                    if view.get(source) != expected or view.identities.get(source) != owner:
                        pending_move_sources.add((source, owner, expected))
            steps.append({'journal': number, 'path': record['journal_path'],
                          'status': 'skip_recovered', 'operations': [],
                          'owned_directories_cleanup_if_empty': [], 'owned_temporary_copies': []})
            continue
        eligible = record['completed'] + ([] if record['intent'] is None else [record['intent']])
        states = [view.state(op, c._owner(record, i), c._move_owner(record, i)) for i, op in enumerate(ops)]
        for i, state in enumerate(states):
            if (i not in eligible or i in record['restored']) and state not in ('before', 'both'):
                raise ValueError('unstarted/restored session operation changed')
            if terminal and record['status'] == 'applied' and i in record['completed'] and i not in record['restored'] and state not in ('after', 'both'):
                raise ValueError('applied session terminal state drift')
        if pending_move_sources and record['status'] == 'recovering':
            # The first unrecorded undo can have finished on disk before the
            # journal update. Only a move observed before, with its bound inode
            # now at the source and no destination, proves that transfer.
            index = next((i for i in reversed(eligible) if i not in record['restored']), None)
            if index is not None and states[index] == 'before' and c._kind(ops[index]) == 'move':
                op = ops[index]
                if view.live_paths.get(op['path']) == op['path']:
                    owner = c._move_owner(record, index)
                    pending_move_sources.discard((op['destination'], owner, (op['before_sha256'], op['mode'])))
        replacements = {op['path']: i for i, op in enumerate(ops) if c._kind(op) == 'replace'}
        changed = {op['path'] for op in ops if c._kind(op) in {'move', 'replace'}}
        for op in ops:
            if c._kind(op) == 'snapshot' and op['path'] not in changed:
                if view.get(op['path']) != (op['before_sha256'], op['mode']):
                    raise ValueError('snapshot read dependency changed')
        for evidence in record['plan'].get('guard_evidence', []):
            i = replacements.get(evidence['path'])
            after = i is not None and states[i] == 'after'
            sha = evidence['after_file_sha256'] if after else evidence['before_file_sha256']
            if view.get(evidence['path']) != (sha, evidence['source_mode']):
                raise ValueError('session guard dependency changed')
        for owner in record.get('created_files', []):
            # Temporary ownership is checked on the actual disk, never fabricated.
            c._check_owned_temp(root, owner, ops[owner['index']], config)
        changes = []
        for i in reversed(eligible):
            if i in record['restored']:
                continue
            op = ops[i]
            kind = c._kind(op)
            if states[i] in ('after', 'linked'):
                if kind != 'snapshot':
                    if kind == 'move' and states[i] == 'after':
                        # _move links into an existing parent; it never creates one.
                        if any(str(p) in view.values for p in PurePosixPath(op['path']).parents):
                            raise ValueError('session move source parent is unavailable')
                        with c._parent(root, op['path']):
                            pass
                    view.set_file(op['path'], (op['before_sha256'], op['mode']))
                    if kind == 'move':
                        # Recovery moves the observed file back without changing
                        # its inode. Never substitute the older journal's owner:
                        # matching bytes on a replacement inode must still fail.
                        identity = view.identities.get(op['destination'])
                        view.identities.pop(op['path'], None)
                        view.live_paths.pop(op['path'], None)
                        if identity is not None:
                            view.identities[op['path']] = identity
                            view.live_paths[op['path']] = view.live_paths[op['destination']]
                    else:
                        # Atomic replacement creates a new inode; its identity
                        # cannot be predicted by a read-only simulation.
                        view.identities.pop(op['path'], None)
                        view.live_paths.pop(op['path'], None)
                if kind != 'replace':
                    view.set_file(op['destination'], None)
                    view.identities.pop(op['destination'], None)
                    view.live_paths.pop(op['destination'], None)
            changes.append({'operation': i, 'path': op['path'], 'kind': kind,
                            'destination': op.get('destination'), 'observed': states[i],
                            'expected_sha256': op['before_sha256'] if kind != 'snapshot' else None})
        for owner in record.get('created_files', []):
            view.set_file(owner['temp'], None)
        retained_dirs = [directory['path'] for directory in reversed(record['created_dirs'])
                         if view.cleanup_directory(directory, namespace_paths)]
        retained_dirs.reverse()
        steps.append({'journal': number, 'path': record['journal_path'],
                      'status': 'skip_recovered' if record['status'] == 'recovered' else 'recover',
                      'operations': changes, 'owned_directories_cleanup_if_empty': retained_dirs,
                      'owned_temporary_copies': [o['temp'] for o in record.get('created_files', [])]})
    if pending_move_sources:
        raise ValueError('recovered session move ownership changed')
    for rel, value in baseline.items():
        # A verified original file precludes descendants, including on reruns
        # where walking through that regular file would correctly return ENOTDIR.
        if value is None and any(baseline.get(str(p)) is not None for p in PurePosixPath(rel).parents):
            continue
        if view.get(rel) != value:
            raise ValueError('session baseline/current state drift')
    return steps


def _preview(root, config, session_path, *, terminal=False):
    root, records, refs = _session(root, config, session_path)
    dependencies, final = _chain(records)
    steps = _simulate(root, records, config, terminal=terminal)
    result = {'schema_version': 1, 'root': str(root), 'status': 'Passed',
              'references': refs, 'config_sha256': c._digest(config),
              'dependencies': dependencies, 'final_constraints': final, 'steps': steps}
    result['fingerprint'] = c._digest(result)
    return result


def recovery_preview(root, config, session_path):
    root = c._root(root)
    with c._project_lock(root, exclusive=False):
        return _preview(root, config, session_path)


def verify(root, config, session_path):
    root = c._root(root)
    with c._project_lock(root, exclusive=False):
        result = _preview(root, config, session_path, terminal=True)
    return {**result, 'meaning': 'session chain and current terminal state; individual journal verify is unchanged'}


def report(root, config, session_path):
    root = c._root(root)
    with c._project_lock(root, exclusive=False):
        _, records, refs = _session(root, config, session_path)
        dependencies, final = _chain(records)
        summaries = []
        for i, record in enumerate(records):
            item = {'journal': i, 'operation_id': record['plan']['operation_id'],
                    'operation_status': record['status'],
                    'superseded_paths': [p for p in _effects(record)[1] if p in final and final[p] > i],
                    'individual_verify': c._verify(root, record, config)}
            summaries.append(item)
        try:
            _simulate(root, records, config, terminal=True)
            status = 'Passed'
        except (ValueError, OSError):
            status = 'Failed'
        statuses = [r['status'] for r in records]
        completion = 'all_recovered' if all(s == 'recovered' for s in statuses) else 'all_applied' if all(s == 'applied' for s in statuses) else 'partial_or_unknown'
        return {'schema_version': 1, 'root': str(root), 'status': status, 'completion': completion if status == 'Passed' else 'Unknown',
                'references': refs, 'journals': summaries, 'dependencies': dependencies,
                'final_constraints': final, 'semantic_acceptance': 'Unknown'}


def cli_recovery_plan(preview):
    # Project paths are data. Keeping them in values lets the ordinary display
    # redactor mask credentials without corrupting indices or exposing dict keys.
    return {**preview, 'schema_version': 2,
            'final_constraints': [{'path': path, 'journal': index}
                                  for path, index in preview['final_constraints'].items()]}


def check_session_output(root, output, refs, recovery_plan_path=None):
    if output is None:
        return
    destination = _external(root, Path(output).expanduser())
    inputs = [refs['path']]
    for group in ('journals', 'reports', 'profiles'):
        inputs.extend(ref['path'] for ref in refs[group])
    if recovery_plan_path is not None:
        inputs.append(str(Path(recovery_plan_path).expanduser().absolute()))
    key = c.protection_key(str(destination))
    try:
        existing = destination.stat()
    except FileNotFoundError:
        existing = None
    for source in inputs:
        if key == c.protection_key(source) or (existing is not None and os.path.samestat(existing, os.stat(source))):
            from .diagnostics import DiagnosticError
            raise DiagnosticError('OUTPUT_INPUT_CONFLICT', 'session output would replace bound input material')


def recover(root, config, session_path, recovery_plan, *, output=None, recovery_plan_path=None):
    root = c._root(root)
    with c._project_lock(root):
        current = _preview(root, config, session_path)
        check_session_output(root, output, current['references'], recovery_plan_path)
        expected = current
        if isinstance(recovery_plan, dict) and recovery_plan.get('schema_version') == 2:
            from .reading import _redact
            expected = _redact(cli_recovery_plan(current))
        # Compare the complete typed JSON, including the original fingerprint
        # which binds details hidden from the exported view. v1 requires an exact plan.
        if not isinstance(recovery_plan, dict) or c._digest(recovery_plan) != c._digest(expected):
            raise ValueError('session recovery preview changed; preview again')
        restored = []
        for step in current['steps']:
            if step['status'] == 'skip_recovered':
                continue
            # The original journals own interruption progress and write-time checks.
            record = c._recover(root, Path(step['path']), config)
            restored.append(record['plan']['operation_id'])
        return {'schema_version': 1, 'root': str(root), 'status': 'Passed',
                'completion': 'all_recovered', 'restored': restored,
                'session_path': current['references']['path']}


def _observed_file(root, config, path, before, after):
    try:
        if c._missing(root, path):
            return {'status': 'missing', 'sha256': None, 'bytes': None}
        data, _ = c._read(root, path, config)
        sha = c._hash(data)
        status = 'matches_before_and_after' if sha == before == after else 'matches_after' if sha == after else 'matches_before' if sha == before else 'different'
        return {'status': status, 'sha256': sha, 'bytes': len(data)}
    except (OSError, ValueError):
        return {'status': 'Unknown', 'sha256': None, 'bytes': None}


def _operation_files(root, config, plan, record=None, backups=None):
    files = []
    for index, op in enumerate(plan['operations']):
        kind = c._kind(op)
        completed = record is not None and index in record['completed']
        restored = record is not None and index in record['restored']
        active = completed and not restored
        changed = op['before_sha256'] != op['after_sha256']
        treatment = ('preview_only' if record is None else 'recovered' if restored or record['status'] == 'recovered'
                     else 'snapshot_only' if active and kind == 'snapshot'
                     else 'moved' if active and kind == 'move'
                     else 'rewritten' if active and changed else 'noop' if active else 'Unknown')
        before_bytes = after_bytes = None
        if backups is not None:
            before = backups[index]
            after = (before.decode('utf-8').replace(op['old'], op['new'], 1).encode('utf-8')
                     if kind == 'replace' else before)
            before_bytes, after_bytes = len(before), len(after)
        try:
            state = c._state(root, op, config, c._owner(record, index) if record else None,
                             c._move_owner(record, index) if record else None)
            current = 'matches_' + state
        except (OSError, ValueError):
            # A later authorized batch can cause this difference as well.
            current = 'different_or_unavailable'
        files.append({'path': op['path'], 'kind': kind, 'destination': op.get('destination'),
                      'before_sha256': op['before_sha256'], 'after_sha256': op['after_sha256'],
                      'before_bytes': before_bytes, 'after_bytes': after_bytes,
                      'byte_delta': after_bytes - before_bytes if before_bytes is not None else None,
                      'treatment': treatment, 'completed_operation': completed,
                      'applied_rewrite': active and (kind == 'move' or kind == 'replace' and changed),
                      'snapshot_created': active and kind == 'snapshot',
                      'current_state': _observed_file(root, config, op['path'], op['before_sha256'], op['after_sha256']),
                      'destination_current_state': (_observed_file(root, config, op['destination'], None, op['after_sha256'])
                                                    if kind != 'replace' else None),
                      'operation_current_state': current})
    return files


def _report_files(report, config):
    scope = report.get('scope')
    sources = scope.get('sources') if isinstance(scope, dict) else None
    observed = report.get('files')
    declared = None
    if isinstance(sources, list) and all(isinstance(p, str) for p in sources):
        declared = set(sources)
    indexed = None
    if isinstance(observed, dict):
        indexed = set(observed)
    elif isinstance(observed, list):
        indexed = set()
        for item in observed:
            if isinstance(item, str):
                indexed.add(item)
            elif isinstance(item, dict) and isinstance(item.get('path'), str):
                indexed.add(item['path'])
            else:
                raise ValueError('invalid report file scope')
    files = []
    for path in sorted((declared or set()) | (indexed or set())):
        relative_parts(path)
        if excluded(path, config):
            raise ValueError('protected report file path')
        metadata = observed.get(path, {}) if isinstance(observed, dict) else {}
        if not isinstance(metadata, dict):
            metadata = {}
        size = metadata.get('size')
        if type(size) is not int or size < 0:
            size = None
        sha = metadata.get('sha256')
        if not isinstance(sha, str) or len(sha) != 64 or any(x not in '0123456789abcdef' for x in sha):
            sha = None
        files.append({'path': path, 'kind': 'check', 'destination': None,
                      'before_sha256': None, 'after_sha256': None,
                      'before_bytes': None, 'after_bytes': None, 'byte_delta': None,
                      'checked_sha256': sha, 'checked_bytes': size,
                      'declared': None if declared is None else path in declared,
                      'inventoried': None if indexed is None else path in indexed,
                      'treatment': 'check_only' if indexed is not None and path in indexed else 'declared_only',
                      'applied_rewrite': False,
                      'current_state': {'status': 'Unknown', 'sha256': None, 'bytes': None}})
    known = declared is not None or indexed is not None
    counts = {'declared_source_count': len(declared) if declared is not None else None,
              'inventoried_file_count': len(indexed) if indexed is not None else None,
              'declared_not_inventoried_count': len(declared - indexed) if declared is not None and indexed is not None else None}
    # Compact reports may omit the per-path index. Preserve their aggregate evidence
    # without treating any individual declared path as observed.
    coverage = report.get('file_coverage')
    if isinstance(coverage, dict):
        count = coverage.get('inventoried_file_count')
        if indexed is None and type(count) is int and count >= 0:
            counts['inventoried_file_count'] = count
        skipped = coverage.get('skipped_counts')
        if isinstance(skipped, dict):
            known_reasons = {'excluded_directory', 'historical_directory', 'excluded_file', 'historical_file',
                             'outside_include', 'outside_include_directory', 'directory_unreadable', 'metadata_error',
                             'max_files', 'max_seconds', 'max_file_bytes', 'max_total_bytes', 'body_read_error',
                             'symlink_directory', 'nonregular_file', 'finding_generation_limit', 'candidate_removed'}
            known_reasons.update('candidate_' + reason for reason in
                                 ('outside_sources', 'excluded_file', 'historical_file', 'outside_include',
                                  'excluded_directory', 'historical_directory'))
            counts['skipped_counts'] = {reason: n for reason, n in skipped.items()
                                        if reason in known_reasons and type(n) is int and n >= 0}
    return (files if known else None), 'Known' if known else 'Unknown', counts


def _is_directory_material(data):
    return (str(data.get('format', '')).startswith('fifan-directory-')
            or data.get('kind') in {'directory-census', 'directory-impact', 'search-config', 'directory-archive'})


def _history_bindings(data):
    """Project bindings only; external roots and references never grant reads."""
    values = []
    containers = [data]
    if isinstance(data.get('plan'), dict):
        containers.append(data['plan'])
    for value in containers:
        values.extend(value[key] for key in ('root', 'project_root') if key in value)
    if data.get('format') == 'fifan-directory-metrics':
        cohort = data.get('cohort')
        if isinstance(cohort, dict) and isinstance(cohort.get('roots'), dict):
            project = cohort['roots'].get('project')
            if isinstance(project, dict) and 'path' in project:
                values.append(project['path'])
    return values


def _directory_history(data, config):
    """Summarize explicit metadata, without following roots or verifying payload.

    Metrics observations are unsealed in their actual public format. Census,
    impact, operation plans/journals and workflow receipts require their seals.
    A stored Passed is reported separately and never becomes current verify.
    """
    from .directory_common import digest, validate_seal
    format = data.get('format')
    operation_formats = {'fifan-directory-plan', 'fifan-directory-journal',
                         'fifan-directory-restore-plan', 'fifan-directory-workflow'}
    metrics_formats = {'fifan-directory-metrics', 'fifan-directory-metrics-evaluation'}
    kind = data.get('kind')
    report_kind = kind if kind in {'directory-census', 'directory-impact'} else None
    verification_report = (format is None and kind in {'search-config', 'directory-archive'}
                           and isinstance(data.get('operation_id'), str) and isinstance(data.get('status'), str))
    if format in operation_formats or report_kind is not None:
        validate_seal(data)
    elif format in metrics_formats or verification_report:
        if 'fingerprint' in data:
            validate_seal(data)
    else:
        raise ValueError('unsupported directory material')
    # Current search.verify returns an unversioned read-only summary; this does
    # not authorize treating arbitrary unversioned operations as valid plans.
    if (not verification_report or 'schema_version' in data) and (type(data.get('schema_version')) is not int or data['schema_version'] != 1):
        raise ValueError('unsupported directory schema')
    plan = data
    if format == 'fifan-directory-journal':
        plan = data.get('plan')
        if not isinstance(plan, dict):
            raise ValueError('invalid directory journal plan')
        validate_seal(plan)
        if (plan.get('format') != 'fifan-directory-plan' or type(plan.get('schema_version')) is not int or plan['schema_version'] != 1
                or plan.get('kind') != kind or plan.get('operation_id') != data.get('operation_id')):
            raise ValueError('directory journal/plan mismatch')
        if any(key in data and key in plan and data[key] != plan[key]
               for key in ('profile_sha256', 'config_sha256', 'root_identity')):
            raise ValueError('directory journal/plan binding mismatch')
    files = None
    source_scope = 'Unknown'

    def declaration(path, scope_kind, treatment, destination=None):
        if path != '.' or scope_kind != 'directory':
            c._relative(path, config)
        if destination is not None:
            c._relative(destination, {})
        return {'path': path, 'scope_kind': scope_kind, 'destination': destination,
                'kind': kind or format, 'treatment': treatment,
                'applied_rewrite': False, 'document_body_governance': False,
                'current_state': {'status': 'Unknown', 'sha256': None, 'bytes': None}}

    def batches(value, treatment):
        if not isinstance(value, list):
            raise ValueError('invalid directory batches')
        result = []
        for entry in value:
            if not isinstance(entry, dict) or 'source' not in entry:
                raise ValueError('invalid directory batch')
            result.append(declaration(entry['source'], 'directory', treatment, entry.get('destination')))
        return result

    if format in {'fifan-directory-plan', 'fifan-directory-journal', 'fifan-directory-restore-plan'}:
        if kind == 'search-config':
            declarations = plan.get('files')
            if not isinstance(declarations, list):
                raise ValueError('invalid search declaration')
            files = [declaration(entry['path'], 'file', 'search_config_recorded') for entry in declarations]
        elif kind == 'directory-archive':
            files = batches(plan.get('batches'), 'archive_operation_recorded')
        else:
            raise ValueError('unsupported directory operation kind')
        source_scope = 'Declared'
    elif report_kind == 'directory-census':
        roots = data.get('scan_roots')
        if not isinstance(roots, list):
            raise ValueError('invalid census scope')
        files = [declaration(path, 'directory', 'metadata_check_only') for path in roots]
        source_scope = 'Declared'
    elif report_kind == 'directory-impact':
        files = batches(data.get('batches'), 'impact_check_only')
        source_scope = 'Declared'
    elif format == 'fifan-directory-workflow':
        request = data.get('request')
        if isinstance(request, dict) and 'batches' in request:
            files = batches(request['batches'], 'workflow_batch_recorded')
            source_scope = 'Declared'
        # Search/inspect workflows without explicit batches do not declare the
        # payload scope in their receipt. Do not follow artifact paths to guess.
    elif format == 'fifan-directory-metrics':
        cohort = data.get('cohort')
        if not isinstance(cohort, dict) or data.get('cohort_sha256') != digest(cohort):
            raise ValueError('invalid metrics cohort')
        files = batches(cohort.get('batches'), 'metadata_measurement_only')
        source_scope = 'Declared'
    # A metrics evaluation and native verify summary carry no source list.
    # Their explicit Unknown scope is not an empty set or a completed action.
    material_kind = format or report_kind or kind
    return {'kind': material_kind, 'operation_kind': kind, 'status': 'recorded',
            'recorded_status': data.get('status', 'Unknown'),
            'recorded_state': data.get('state', 'preview_only' if format in {'fifan-directory-plan', 'fifan-directory-restore-plan'} else 'Unknown'),
            'files': files, 'source_scope': source_scope, 'applied_rewrite': False,
            'document_body_governance': False, 'verification': 'Not run',
            'meaning': 'Stored declarations or observations only; current payload and external roots were not verified.'}


def history(root, config, records_dirs, *, max_files=MAX_RECORDS, max_bytes=MAX_TOTAL):
    root = c._root(root)
    if not 1 <= max_files <= MAX_RECORDS or not 1 <= max_bytes <= MAX_TOTAL:
        raise ValueError('invalid history budget')
    if not records_dirs:
        raise ValueError('explicit records directories required')
    budget, entries, skipped, visited = [0, 0, max_bytes, max_files], [], 0, 0
    unreadable = 0
    unbound_directory = 0
    pending = [_external(root, p) for p in records_dirs]
    seen = set()
    with c._project_lock(root, exclusive=False):
        while pending:
            directory = pending.pop()
            if str(directory) in seen:
                continue
            seen.add(str(directory))
            fd = c._open_directory(directory)
            try:
                names = []
                with os.scandir(fd) as iterator:
                    for entry in iterator:
                        visited += 1
                        if visited > max_files:
                            raise ValueError('history entry budget exceeded')
                        names.append(entry.name)
                for name in sorted(names):
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    path = directory / name
                    if stat.S_ISLNK(st.st_mode):
                        skipped += 1
                    elif stat.S_ISDIR(st.st_mode):
                        pending.append(path)
                    elif stat.S_ISREG(st.st_mode) and name.endswith('.json'):
                        try:
                            data, sha, _ = _load(root, path, budget, private=True)
                        except (ValueError, OSError):
                            if budget[0] > max_bytes or budget[1] > max_files:
                                raise ValueError('history material budget exceeded')
                            unreadable += 1
                            skipped += 1
                            continue
                        plan = data.get('plan', data)
                        bindings = _history_bindings(data)
                        if str(root) not in bindings:
                            if _is_directory_material(data) and not any(isinstance(v, str) and v for v in bindings):
                                unbound_directory += 1
                            skipped += 1
                            continue
                        item = {'path': str(path), 'sha256': sha, 'semantic_acceptance': 'Unknown',
                                'files': None, 'source_scope': 'Unknown'}
                        try:
                            if any(value != str(root) for value in bindings):
                                raise ValueError('conflicting record project bindings')
                            if _is_directory_material(data):
                                item.update(_directory_history(data, config))
                            elif 'backups' in data:
                                backups = c._validate_record(root, data, config)
                                item['files'] = _operation_files(root, config, plan, data, backups)
                                item['source_scope'] = 'Known'
                                result = c._verify(root, data, config)
                                applied = data['status'] == 'applied'
                                item.update(kind='journal', status=data['status'], applied_rewrite=applied and any(c._kind(o) == 'move' or (c._kind(o) == 'replace' and o['before_sha256'] != o['after_sha256']) for o in plan['operations']),
                                            recorded_byte_reduction=applied and any(c._kind(o) == 'replace' and len(b) > len(b.decode('utf-8').replace(o['old'], o['new'], 1).encode('utf-8')) for o, b in zip(plan['operations'], backups)),
                                            archive_created=applied and any(c._kind(o) in {'move', 'snapshot'} for o in plan['operations']), recovered=data['status'] == 'recovered',
                                            current_drift=result['journal_consistency'] == 'Failed', verification=result['status'])
                            elif 'operations' in data:
                                c._validate_plan(root, data, config, current=False)
                                item['files'] = _operation_files(root, config, data)
                                item['source_scope'] = 'Known'
                                item.update(kind='plan', status='preview_only', applied_rewrite=False)
                            elif data.get('schema_version') == 1 and 'checks' in data:
                                item['files'], item['source_scope'], item['file_coverage'] = _report_files(data, config)
                                item.update(kind='report', status='check_only', applied_rewrite=False)
                            else:
                                skipped += 1
                                continue
                        except (ValueError, OSError, KeyError, TypeError, UnicodeError):
                            item.update(kind='Unknown', status='Unknown', source_scope='Unknown', files=None)
                        entries.append(item)
            finally:
                os.close(fd)
    status = 'Unknown' if unreadable or unbound_directory or any(x['status'] == 'Unknown' or x['source_scope'] == 'Unknown' for x in entries) else 'Passed'
    return {'schema_version': 1, 'root': str(root), 'status': status, 'records': entries,
            'coverage': {'status': status, 'explicit_record_directories_complete': True,
                         'project_document_coverage': 'Unknown', 'unreadable_materials': unreadable,
                         'unbound_directory_materials': unbound_directory,
                         'meaning': 'Only explicit record materials were searched; absent paths are not proof of no governance.'},
            'skipped': skipped, 'read_bytes': budget[0], 'visited_entries': visited,
            'semantic_acceptance': 'Unknown'}
