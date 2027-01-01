from __future__ import annotations

import fnmatch
import hashlib
from .platform_io import os
import stat
import time
import unicodedata
from collections import Counter
from pathlib import Path

from .models import Context, FileRecord, Finding, overlay_content_size

ALWAYS_EXCLUDED = {".git", ".venv", ".venv39", ".venv313", ".venv315", "__pycache__", ".pytest_cache", "node_modules", "Library", "Temp", "Obj", "Logs", ".fifan-maintenance"}


def historical(path: str) -> bool:
    parts = Path(path).parts
    return any(p.lower() in {"history", "archive", "archives", "evidence", "artcandidates"} for p in parts[:-1]) or "_HISTORY_" in Path(path).name.upper() or Path(path).name.upper().startswith("REPORT_")


def matches(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns if "/" in pattern or "/" not in path)



def protection_key(value):
    """Compare protection aliases conservatively; never use this key for IO.

    This does not normalize selected paths, config fingerprints or ordinary
    include matching. Case-sensitive volumes may conservatively protect more.
    """
    return unicodedata.normalize('NFC', unicodedata.normalize('NFC', value).casefold())


def excluded(path, config):
    """One protection predicate for bodies, metadata and Git-name reporting."""
    path = protection_key(path)
    parts = path.split('/')
    if any(part in {'.git', '.venv', '.venv39', '.venv313', '.venv315', '.env'} or part.startswith('.env.') for part in parts):
        return True
    patterns = [protection_key(pattern) for pattern in config.get('exclude', []) + config.get('protected', [])]
    prefixes = ['/'.join(parts[:index]) for index in range(1, len(parts) + 1)]
    return any(matches(prefix, patterns) or matches(prefix + '/', patterns) for prefix in prefixes) or any(path == pattern.removesuffix('/**') for pattern in patterns)

def _can_extend_prefix(prefix, pattern):
    # fnmatch operates on the full path. A star can consume the rest of
    # this prefix (including slashes) and the pattern can continue below it.
    index = 0
    for char in prefix:
        if index >= len(pattern):
            return False
        token = pattern[index]
        index += 1
        if token == '*':
            return True
        if token == '[':
            # A leading ']' is a member, after the optional negation marker.
            # Without a closing ']', fnmatch treats '[' as a literal.
            start = index - 1
            search = index + int(pattern.startswith('!', index))
            search += int(pattern.startswith(']', search))
            end = pattern.find(']', search)
            if end >= 0:
                if not fnmatch.fnmatchcase(char, pattern[start:end + 1]):
                    return False
                index = end + 1
                continue
        if token != '?' and char != token:
            return False
    # A directory needs room for at least one filename character.
    return index < len(pattern)


def _directory_may_match(rel, includes):
    prefix = rel + '/'
    return any('/' in pattern and not pattern.endswith('/') and _can_extend_prefix(prefix, pattern)
               for pattern in includes)


def _directory_skip(ctx, rel):
    name = rel.rsplit('/', 1)[-1]
    if name in ALWAYS_EXCLUDED or name.endswith('.egg-info') or excluded(rel, ctx.config):
        return 'excluded_directory'
    if not ctx.inventory and not ctx.config.get('_explicit_include') and historical(rel + '/placeholder'):
        return 'historical_directory'
    return None


def _file_skip(ctx, rel):
    name = rel.rsplit('/', 1)[-1]
    if name == '.DS_Store' or excluded(rel, ctx.config):
        return 'excluded_file'
    if not ctx.inventory:
        if not ctx.config.get('_explicit_include') and historical(rel):
            return 'historical_file'
        if not matches(rel, ctx.config['include']):
            return 'outside_include'
    return None


def _candidate_skip(ctx, rel, sources):
    if sources is not None:
        if rel not in sources:
            return 'outside_sources'
        return 'excluded_file' if excluded(rel, ctx.config) else None
    for parent in Path(rel).parents:
        if parent != Path('.'):
            reason = _directory_skip(ctx, parent.as_posix())
            if reason:
                return reason
    return _file_skip(ctx, rel)


class _ScanLimit(Exception):
    pass


def collect(ctx: Context) -> list[Finding]:
    task = ctx.config.get('_task')
    sources = set(task['sources']) if task else None
    overlay = ctx.config.get('_overlay', {})
    added = set()
    unavailable = set()
    skipped = Counter()
    state = ctx.observations['inventory'] = {
        'added': added, 'skipped': skipped, 'enumeration_complete': True,
        'candidate_classification_complete': not overlay,
    }
    findings = []
    deadline = time.monotonic() + ctx.config['max_seconds']
    seen = 0

    def time_check():
        if time.monotonic() > deadline:
            raise _ScanLimit('max_seconds')

    def unreadable(rel, error):
        state['enumeration_complete'] = False
        skipped['metadata_error'] += 1
        findings.append(Finding('inventory', 'read_error', '文件不可安全盘点：' + type(error).__name__, rel, status='Unknown'))

    def walk_error(error):
        state['enumeration_complete'] = False
        skipped['directory_unreadable'] += 1
        findings.append(Finding('inventory', 'directory_unreadable', '目录不可读取，扫描范围不完整', status='Unknown'))

    def record(rel, get_stat):
        nonlocal seen
        time_check()
        if rel in unavailable:
            return
        if rel in overlay and overlay[rel] is None:
            if task:
                unreadable(rel, FileNotFoundError(rel))
            return
        if seen >= ctx.config['max_files']:
            raise _ScanLimit('max_files')
        seen += 1
        try:
            if rel in added:
                info = None
            else:
                info = get_stat()
                if not stat.S_ISREG(info.st_mode):
                    kind = 'symlink' if stat.S_ISLNK(info.st_mode) else 'special'
                    if task:
                        raise ValueError('source must be regular file')
                    ctx.files[rel] = FileRecord(rel, info.st_size, None, info.st_mtime_ns, kind)
                    skipped['nonregular_file'] += 1
                    findings.append(Finding('inventory', 'nonregular_skipped', '未读取链接或特殊文件', rel, status='Blocked', severity='info'))
                    return
            if rel in overlay:
                size = overlay_content_size(overlay[rel])
            else:
                size = info.st_size
            ctx.files[rel] = FileRecord(rel, size, None, info.st_mtime_ns if info else 0)
        except (OSError, ValueError) as error:
            unreadable(rel, error)
            return
        if size > ctx.config['max_file_bytes'] or size + ctx._read_total > ctx.config['max_total_bytes']:
            reason = 'max_file_bytes' if size > ctx.config['max_file_bytes'] else 'max_total_bytes'
            skipped[reason] += 1
            findings.append(Finding('inventory', 'hash_limit', '达到单文件或总读取预算，未计算内容哈希', rel, status='Unknown', severity='info'))
            return
        try:
            data = ctx.read_bytes(rel)
            ctx.files[rel].size = len(data)
            ctx.files[rel].sha256 = hashlib.sha256(data).hexdigest()
        except (OSError, ValueError) as error:
            skipped['body_read_error'] += 1
            findings.append(Finding('inventory', 'read_error', '正文不可读取：' + type(error).__name__, rel, status='Unknown'))
            return
        if (ctx.markdown_prefetch is not None and info is not None and rel.lower().endswith(('.md', '.markdown'))
                and len(ctx.markdown_prefetch) < 512 and ctx.markdown_prefetch_bytes + len(data) <= 1024 * 1024):
            stamp = ctx.file_stamp(info)
            try:
                if stamp != ctx.file_stamp(ctx.metadata(rel)):
                    return
            except (OSError, ValueError):
                # The completed inventory hash remains valid for its read.
                # Let each check inspect the current path independently.
                return
            import base64
            ctx.markdown_prefetch[rel] = [stamp, base64.b64encode(data).decode('ascii')]
            ctx.markdown_prefetch_bytes += len(data)

    def walk_disk():
        for base, dirs, names, directory_fd in os.fwalk(ctx.root, follow_symlinks=False, onerror=walk_error):
            time_check()
            parent = Path(base).relative_to(ctx.root)
            kept = []
            for name in sorted(dirs):
                time_check()
                rel = (parent / name).as_posix()
                reason = _directory_skip(ctx, rel)
                if reason:
                    skipped[reason] += 1
                elif not ctx.inventory and not _directory_may_match(rel, ctx.config['include']):
                    skipped['outside_include_directory'] += 1
                elif (Path(base) / name).is_symlink():
                    state['enumeration_complete'] = False
                    skipped['symlink_directory'] += 1
                    findings.append(Finding('inventory', 'symlink_not_followed', '不遍历目录符号链接', rel, status='Blocked', severity='info'))
                else:
                    kept.append(name)
            dirs[:] = kept
            for name in sorted(names):
                time_check()
                rel = (parent / name).as_posix()
                reason = _file_skip(ctx, rel)
                if reason:
                    skipped[reason] += 1
                elif rel not in added:
                    record(rel, lambda: os.stat(name, dir_fd=directory_fd, follow_symlinks=False))

    try:
        for rel, value in overlay.items():
            time_check()
            reason = _candidate_skip(ctx, rel, sources)
            if reason:
                skipped['candidate_' + reason] += 1
            elif value is None:
                skipped['candidate_removed'] += 1
            else:
                try:
                    ctx.metadata(rel)
                except FileNotFoundError:
                    added.add(rel)
                except (OSError, ValueError) as error:
                    unavailable.add(rel)
                    unreadable(rel, error)
        state['candidate_classification_complete'] = not unavailable
        if task:
            for rel in task['sources']:
                record(rel, lambda: ctx.metadata(rel))
        else:
            walk_disk()
            for rel in sorted(added):
                record(rel, lambda: ctx.metadata(rel))
    except _ScanLimit as error:
        state['enumeration_complete'] = False
        skipped[str(error)] += 1
        findings.append(Finding('inventory', 'scan_limit', '盘点达到文件数或时间上限，未检查部分保持 Unknown', status='Unknown'))
    return findings


def file_coverage(ctx, generation_limited=False):
    state = ctx.observations['inventory']
    skipped = state['skipped'].copy()
    if generation_limited:
        skipped['finding_generation_limit'] += 1
    enumerated = state['enumeration_complete'] and not generation_limited
    hashed = sum(record.sha256 is not None for record in ctx.files.values())
    complete = enumerated and hashed == len(ctx.files)
    added = state['added']
    recorded = sum(path in ctx.files for path in added)
    def examples(paths):
        # Bound both count and bytes without truncating a pathname.
        selected = []
        size = 0
        for path in sorted(paths):
            size += len(path.encode('utf-8', errors='surrogatepass'))
            if len(selected) == 10 or size > 1024:
                break
            selected.append(path)
        return selected

    sample = examples(added)
    pending = added.difference(ctx.files)
    return {
        'declared_source_count': len(ctx.config['_task']['sources']) if ctx.config.get('_task') else None,
        'inventoried_file_count': len(ctx.files), 'hashed_file_count': hashed,
        'enumeration_complete': enumerated, 'hashes_complete': complete, 'complete': complete,
        'zero_match': not ctx.files if enumerated else None, 'skipped_counts': dict(skipped),
        'candidate_classification_complete': state['candidate_classification_complete'],
        'candidate_added_count': len(added), 'candidate_added_inventoried_count': recorded,
        'candidate_added_pending_count': len(added) - recorded,
        'candidate_added_hashed_count': sum(ctx.files[path].sha256 is not None for path in added.intersection(ctx.files)),
        'candidate_added_paths': sample, 'candidate_added_pending_paths': examples(pending), 'sample_limit': 10,
        'candidate_added_paths_truncated': len(sample) < len(added),
    }
