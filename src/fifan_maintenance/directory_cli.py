"""Directory commands are separate from the established file-change formats."""
from __future__ import annotations

from pathlib import Path
import stat


def add_parser(commands):
    group = commands.add_parser('directory', help='Bounded directory and search maintenance')
    actions = group.add_subparsers(dest='directory_action', required=True)
    names = ('census', 'impact', 'search-preview', 'archive-preview', 'apply',
             'verify', 'locate', 'restore-preview', 'restore', 'recover', 'workflow', 'reference-estimate', 'reference-advance')
    for name in names:
        cmd = actions.add_parser(name)
        cmd.add_argument('--project', '--root', required=True)
        cmd.add_argument('--profile', required=True)
        cmd.add_argument('--output')
        cmd.add_argument('--max-output-bytes', type=int, default=8192)
        if name == 'census':
            cmd.add_argument('--hash-candidates', nargs='+')
        if name in ('impact', 'archive-preview', 'workflow', 'reference-estimate', 'reference-advance'):
            cmd.add_argument('--request', required=name not in ('workflow', 'reference-estimate', 'reference-advance'))
        if name in ('search-preview', 'archive-preview', 'apply', 'restore-preview', 'restore', 'workflow'):
            cmd.add_argument('--plan', required=name != 'workflow')
        if name in ('verify', 'locate', 'restore-preview', 'recover', 'workflow'):
            cmd.add_argument('--journal', required=name != 'workflow')
        if name == 'locate':
            cmd.add_argument('--original', required=True)
        if name not in ('census', 'impact', 'search-preview'):
            cmd.add_argument('--archive-root')
        if name in ('archive-preview', 'apply', 'restore', 'recover', 'workflow'):
            cmd.add_argument('--records-dir', required=True)
        if name == 'reference-advance':
            cmd.add_argument('--resume')
            cmd.add_argument('--reference-fingerprint')
            cmd.add_argument('--max-batches', type=int, default=1)
        if name == 'workflow':
            cmd.add_argument('--phase', choices=('inspect', 'search', 'archive', 'restore'), default='inspect')
            cmd.add_argument('--resume')


def _summary(value):
    """A private plan or journal must never be printed as a public report."""
    allowed = ('format', 'schema_version', 'kind', 'status', 'state', 'root', 'project_root',
               'operation_id', 'fingerprint', 'journal_path', 'workflow_path',
               'plan_path', 'phase', 'completion', 'reason_code')
    result = {key: value[key] for key in allowed if key in value}
    if 'status' not in result:
        result['status'] = 'Passed' if result.get('state') in ('Archived', 'Restored') else 'Unknown'
    if isinstance(value.get('batches'), list):
        result['batch_count'] = len(value['batches'])
    if isinstance(value.get('operations'), list):
        result['operation_count'] = len(value['operations'])
    return result


def _implementation(value):
    if value.get('kind') == 'search-config':
        from . import search_view
        return search_view
    if value.get('kind') == 'directory-archive':
        from . import directory_archive
        return directory_archive
    from .directory_common import DirectoryError
    raise DirectoryError('DIRECTORY_FORMAT_UNSUPPORTED')


def _compact_workflow_output(value, output, limit):
    from .reading import _json, _redact
    summary = {'status': value['status'], 'batch_count': len(value['batch_summary']),
               'output_truncated': True, 'state': value['state'], 'workflow_path': value['workflow_path'],
               'restore_entry': value['restore_entry']}
    if value.get('reason_code'):
        summary['reason_code'] = value['reason_code']
    if output:
        summary['full_output_path'] = str(Path(output).expanduser().absolute())
    for name in ('restore_entry', 'reason_code', 'state', 'full_output_path', 'workflow_path'):
        rendered = _json(_redact(summary))
        if len(rendered.encode('utf-8')) <= limit:
            return rendered
        summary.pop(name, None)
    # At the minimum budget an absolute path may not fit. The ID locates
    # workflow-<id>/workflow.json under the original records directory.
    summary['operation_id'] = value['operation_id']
    return _json(summary)


def _output(profile, args, value):
    from .cli import output_file
    from .reading import bounded_json, _redact
    import json
    if args.output:
        output_file(args.output, json.dumps(_redact(value), ensure_ascii=False, indent=2), profile.root)
    limit = min(args.max_output_bytes, profile.budgets['max_output_bytes'])
    rendered = bounded_json(value, limit)
    if 'batch_summary' in value and json.loads(rendered).get('output_truncated'):
        rendered = _compact_workflow_output(value, args.output, limit)
    print(rendered, end='')
    if value.get('status') == 'Blocked':
        return 2
    return 1 if value.get('status') == 'Failed' else 0


def _protect_runtime_output(profile, args, path):
    """Reserve payload roots and the engine's private record namespace."""
    from .directory_common import canonical_destination, DirectoryError, _key
    archive = profile.data.get('archive', {})
    key = tuple(map(_key, path.parts))
    for field in ('archive_root', 'records_dir'):
        for value in dict.fromkeys((archive.get(field), getattr(args, field, None))):
            if not value:
                continue
            root = canonical_destination(Path(value).expanduser().absolute())
            root_key = tuple(map(_key, root.parts))
            if key[:len(root_key)] != root_key:
                continue
            relative = key[len(root_key):]
            if (field == 'archive_root' or not relative or relative[-1].endswith('.directory.json')
                    or any(part.startswith('workflow-') for part in relative[:-1])):
                raise DirectoryError('OUTPUT_INPUT_CONFLICT', 'output overlaps private records or archive payload')


def _protect_bound_journal(value, outputs, supplied=None):
    from .directory_common import DirectoryError, _absolute, _key, validate_seal

    validate_seal(value)
    # The artifact only declares the binding. Do not open an embedded path
    # during output preflight or accept a matching journal copied elsewhere.
    journal = _absolute(value.get('journal_path'))
    key = tuple(map(_key, journal.parts))
    if any(tuple(map(_key, path.parts)) == key for path in outputs):
        raise DirectoryError('OUTPUT_INPUT_CONFLICT', 'output overlaps the bound recovery journal')
    if supplied is not None and str(Path(supplied).expanduser().absolute()) != str(journal):
        raise DirectoryError('JOURNAL_INVALID', 'journal input must use its recorded path')


def run(root, config, args):
    from .directory_common import load_profile, load_artifact, write_artifact, DirectoryError, canonical_destination
    profile = load_profile(root, config, args.profile)
    action = args.directory_action
    from .reading import bounded_json
    bounded_json({}, min(args.max_output_bytes, profile.budgets['max_output_bytes']))
    # Check all output destinations before running a mutating operation. A
    # preview must not acquire a project write through its plan filename.
    outputs = [args.output]
    if action in ('search-preview', 'archive-preview', 'restore-preview'):
        outputs.append(args.plan)
    output_paths = []
    for name in outputs:
        if name is None:
            continue
        path = canonical_destination(Path(name).expanduser().absolute())
        output_paths.append(path)
        _protect_runtime_output(profile, args, path)
        if path.is_relative_to(profile.root):
            raise DirectoryError('OUTPUT_INSIDE_PROJECT')
        for parent in (path, *path.parents):
            if parent.is_symlink():
                raise DirectoryError('PROTECTED_PATH')
        if path.exists() and not stat.S_ISREG(path.stat().st_mode):
            raise DirectoryError('PROTECTED_PATH')
        input_names = ('profile', 'request', 'journal', 'resume')
        if action not in ('search-preview', 'archive-preview', 'restore-preview'):
            input_names += ('plan',)
        from .directory_common import _key
        if any(getattr(args, key, None) and _key(str(path)) == _key(str(canonical_destination(Path(getattr(args, key)).expanduser().absolute()))) for key in input_names):
            raise DirectoryError('OUTPUT_INPUT_CONFLICT')
    # Output aliases must not overwrite a profile, input request, private plan,
    # or journal after a successful project mutation.
    if args.output:
        output = canonical_destination(Path(args.output).expanduser().absolute())
        inputs = [getattr(args, name, None) for name in ('profile', 'request', 'plan', 'journal', 'resume')]
        if any(path and _key(str(output)) == _key(str(canonical_destination(Path(path).expanduser().absolute()))) for path in inputs):
            raise DirectoryError('OUTPUT_INPUT_CONFLICT')
    limit = profile.budgets['max_artifact_bytes']
    journal_input = getattr(args, 'journal', None)
    journal = None
    if journal_input is not None:
        journal = load_artifact(Path(journal_input).expanduser().absolute(), limit=limit)
        _protect_bound_journal(journal, output_paths, supplied=journal_input)
    if action in ('reference-estimate', 'reference-advance'):
        from .reference_batches import estimate, advance
        from .directory_census import _References, _request_batches
        request = load_artifact(args.request, limit=limit) if args.request else None
        sources = tuple(item['source'] for item in _request_batches(profile, request)) if request is not None else ()
        reader = _References(profile, sources)
        roots = [item['path'] for item in profile.data['reference_sources']]
        result = (estimate(reader, roots) if action == 'reference-estimate' else advance(reader, roots,
            request=request, resume=load_artifact(args.resume, limit=limit) if args.resume else None,
            expected_fingerprint=args.reference_fingerprint, max_batches=args.max_batches))
        from .cleanup_cli import _emit_reference
        return _emit_reference(profile, args, result)
    if action == 'census':
        from .directory_census import census
        return _output(profile, args, census(profile, hash_candidates=args.hash_candidates))
    if action == 'impact':
        from .directory_census import impact
        return _output(profile, args, impact(profile, load_artifact(args.request, limit=limit)))
    if action == 'workflow':
        from .directory_workflow import workflow
        result = workflow(profile, phase=args.phase,
            request=load_artifact(args.request, limit=limit) if args.request else None,
            plan=load_artifact(args.plan, limit=limit) if args.plan else None,
            journal=journal,
            archive_root=args.archive_root, records_dir=args.records_dir, resume=args.resume)
        return _output(profile, args, result)
    if action in ('search-preview', 'archive-preview'):
        if action == 'search-preview':
            from .search_view import search_preview
            result = search_preview(profile)
        else:
            from .directory_archive import archive_preview
            result = archive_preview(profile, load_artifact(args.request, limit=limit),
                                     args.archive_root, args.records_dir)
        write_artifact(args.plan, result, limit=limit)
        public = {**_summary(result), 'plan_path': str(Path(args.plan).expanduser().absolute())}
        return _output(profile, args, public)
    if action in ('apply', 'restore'):
        value = load_artifact(args.plan, limit=limit)
        module = _implementation(value)
        if action == 'restore':
            _protect_bound_journal(value, output_paths)
        function = module.apply if action == 'apply' else module.restore
        if value['kind'] == 'directory-archive':
            result = function(profile, value, args.archive_root, args.records_dir)
        else:
            result = function(profile, value, args.records_dir)
        return _output(profile, args, _summary(result))
    value = journal
    module = _implementation(value)
    if action == 'locate':
        if value['kind'] != 'directory-archive':
            raise DirectoryError('DIRECTORY_FORMAT_UNSUPPORTED')
        return _output(profile, args, module.locate(profile, value, args.original, args.archive_root))
    if action == 'restore-preview':
        if value['kind'] == 'directory-archive':
            result = module.restore_preview(profile, value, args.archive_root)
        else:
            result = module.restore_preview(profile, value)
        write_artifact(args.plan, result, limit=limit)
        return _output(profile, args, {**_summary(result), 'plan_path': str(Path(args.plan).expanduser().absolute())})
    if action == 'verify':
        result = module.verify(profile, value, args.archive_root) if value['kind'] == 'directory-archive' else module.verify(profile, value)
        return _output(profile, args, result)
    if action == 'recover':
        result = module.recover(profile, value, args.archive_root, args.records_dir) if value['kind'] == 'directory-archive' else module.recover(profile, value, args.records_dir)
        return _output(profile, args, _summary(result))
    raise DirectoryError('DIRECTORY_FORMAT_UNSUPPORTED')
