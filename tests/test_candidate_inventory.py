import hashlib
import json
import os
import subprocess
import sys

import pytest

from fifan_maintenance.engine import run


def cli(project, *args, expected=(0,)):
    command = [sys.executable, '-B', '-m', 'fifan_maintenance.cli', args[0], '--project', str(project), *map(str, args[1:])]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=15, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    assert proc.returncode in expected, (proc.stdout, proc.stderr)
    return json.loads(proc.stdout)


def test_candidate_snapshot_checked_before_write(tmp_path):
    project = tmp_path / 'p'
    project.mkdir()
    source = b'[terms](terms.txt)\n'
    (project / 'guide.md').write_bytes(source)
    (project / 'terms.txt').touch()
    baseline, request, plan = (tmp_path / name for name in ('before.json', 'request.json', 'plan.json'))
    result = cli(project, 'check', '--checks', 'links', '--format', 'json', '--state', baseline)
    assert result['file_coverage']['inventoried_file_count'] == 1
    request.write_text(json.dumps({'version': 2, 'operations': [
        {'kind': 'snapshot', 'path': 'guide.md', 'destination': 'docs/new/copy.md',
         'expected_sha256': hashlib.sha256(source).hexdigest(),
         'origin': {'reference_base': '.', 'classification_basis': 'synthetic snapshot'}}]}))
    cli(project, 'preview', '--request', request, '--plan', plan)
    comparison = cli(project, 'compare', '--before', baseline, '--plan', plan, expected=(1,))
    assert comparison['status'] == 'Failed' and comparison['no_new_issues'] is False
    assert comparison['domains']['local_targets']['status'] == 'Failed'
    assert comparison['file_coverage']['after']['candidate_added_paths'] == ['docs/new/copy.md']
    assert any(f['path'] == 'docs/new/copy.md' and f['code'] == 'missing-target' for f in comparison['new'])
    assert not (project / 'docs').exists()
    assert (project / 'guide.md').read_bytes() == source


def test_multilevel_include_only_and_clean_zero(tmp_path):
    (tmp_path / '.fifan-maintenance.json').write_text(json.dumps({'include': ['docs/*/*.md']}))
    (tmp_path / 'docs' / 'topic').mkdir(parents=True)
    (tmp_path / 'docs' / 'root.md').touch()
    report = cli(tmp_path, 'check', '--checks', 'links', '--format', 'json')
    coverage = report['file_coverage']
    assert coverage['declared_source_count'] is None and coverage['zero_match'] and coverage['complete']
    (tmp_path / 'docs' / 'topic' / 'included.md').write_text('[bad](oops.md)')
    report = cli(tmp_path, 'check', '--checks', 'links', '--format', 'json', expected=(1,))
    assert report['file_count'] == 1 and report['file_coverage']['zero_match'] is False
    assert report['findings'][0]['path'] == 'docs/topic/included.md'


def test_move_and_replacement_match_candidate_bytes(tmp_path):
    (tmp_path / 'a.md').write_text('original')
    (tmp_path / 'b.md').write_text('before')
    proposed = {'docs/new/moved.md': b'original', 'a.md': None, 'b.md': b'after with extra text'}
    report = run(tmp_path, checks=[], overlay=proposed)
    assert set(report['files']) == {'docs/new/moved.md', 'b.md'}
    for path, record in report['files'].items():
        assert record['size'] == len(proposed[path])
        assert record['sha256'] == hashlib.sha256(proposed[path]).hexdigest()
    coverage = report['file_coverage']
    assert coverage['candidate_added_paths'] == ['docs/new/moved.md']
    assert coverage['skipped_counts']['candidate_removed'] == 1
    assert coverage['candidate_added_hashed_count'] == coverage['candidate_added_inventoried_count'] == 1
    assert coverage['complete'] and coverage['candidate_added_pending_count'] == 0
    assert not report['findings']


def test_overlay_obeys_scope_history_protection_and_no_sibling_enumeration(tmp_path, monkeypatch):
    proposed = {'.env.local': b'private', 'docs/.ENV/hidden.md': b'private',
                'docs/Temp/not.md': b'not a source', 'docs/archive/old.md': b'history',
                'outside/deep.md': b'outside', 'docs/new.md': b'ok'}
    (tmp_path / '.fifan-maintenance.json').write_text(json.dumps({'exclude': ['.fifan-maintenance.json']}))
    report = run(tmp_path, checks=[], overlay=proposed)
    assert set(report['files']) == {'docs/new.md'}
    assert report['metrics']['inventory_read_bytes'] == 2
    assert report['file_coverage']['candidate_added_paths'] == ['docs/new.md']
    assert sum(n for k, n in report['file_coverage']['skipped_counts'].items() if k.startswith('candidate_')) == 5

    def forbidden(*args, **kwargs):
        pytest.fail('exact sources must not enumerate sibling directories')

    monkeypatch.setattr('fifan_maintenance.inventory.os.fwalk', forbidden)
    report = run(tmp_path, checks=[], overlay=proposed, files=['docs/new.md'])
    assert set(report['files']) == {'docs/new.md'}
    assert report['file_coverage']['declared_source_count'] == 1
    assert report['file_coverage']['skipped_counts'] == {'candidate_outside_sources': 5}


def test_incomplete_candidate_is_distinct_from_clean_zero_and_hash_limit(tmp_path):
    (tmp_path / '.fifan-maintenance.json').write_text(json.dumps({'max_files': 1, 'include': ['docs/**']}))
    proposed = {f'docs/{number:02d}.md': b'x' for number in range(15)}
    report = run(tmp_path, checks=['links', 'documents'], overlay=proposed)
    scope = report['file_coverage']
    assert scope['candidate_added_count'] == 15 and scope['candidate_added_inventoried_count'] == 1
    assert scope['candidate_added_pending_count'] == 14
    assert scope['candidate_added_paths_truncated'] and len(scope['candidate_added_paths']) == 10
    assert set(scope['candidate_added_pending_paths']).isdisjoint(report['files'])
    assert not scope['enumeration_complete'] and scope['zero_match'] is None and scope['skipped_counts']['max_files'] == 1
    for name in ('local_targets', 'local_anchors', 'external', 'document_hints'):
        domain = report['coverage_domains'][name]
        assert domain['status'] == 'Unknown' and not domain['complete']

    (tmp_path / '.fifan-maintenance.json').write_text(json.dumps({'max_file_bytes': 1, 'include': ['docs/**']}))
    report = run(tmp_path, checks=[], overlay={'docs/too-big.md': b'large'})
    scope = report['file_coverage']
    assert scope['enumeration_complete'] and scope['zero_match'] is False and not scope['hashes_complete']
    assert scope['skipped_counts']['max_file_bytes'] == 1
    assert report['file_bytes'] == 5 and report['metrics']['inventory_read_bytes'] == 0


def test_exact_source_missing_and_candidate_parent_symlink(tmp_path):
    (tmp_path / 'actual').mkdir()
    (tmp_path / 'docs').symlink_to(tmp_path / 'actual', target_is_directory=True)
    report = run(tmp_path, checks=[], overlay={'docs/injected.md': b'should not be read'})
    assert report['file_count'] == 0 and report['file_coverage']['zero_match'] is None
    assert not report['file_coverage']['candidate_classification_complete']
    report = run(tmp_path, checks=[], files=['missing.md'])
    scope = report['file_coverage']
    assert scope['declared_source_count'] == 1 and not scope['complete'] and scope['zero_match'] is None


@pytest.mark.parametrize('pattern', ['docs/[ab]/page.md', 'docs/?/page.md'])
@pytest.mark.parametrize('symlink', [False, True])
def test_impossible_directory_is_pruned_before_traversal(tmp_path, monkeypatch, pattern, symlink):
    from fifan_maintenance import inventory

    project = tmp_path / 'project'
    docs = project / 'docs'
    docs.mkdir(parents=True)
    vendor = docs / 'vendor'
    if symlink:
        target = tmp_path / 'outside'
        target.mkdir()
        vendor.symlink_to(target, target_is_directory=True)
    else:
        vendor.mkdir()
    (vendor / 'page.md').write_text('[bad](missing.md)')
    (project / '.fifan-maintenance.json').write_text(json.dumps({'include': [pattern]}))
    visited = []
    original = os.fwalk

    def observed(*args, **kwargs):
        for item in original(*args, **kwargs):
            visited.append(item[0])
            yield item

    monkeypatch.setattr(inventory.os, 'fwalk', observed)
    report = run(project, checks=['links'])
    assert str(vendor) not in visited
    assert report['file_coverage']['complete'] and report['file_coverage']['zero_match']
    assert report['file_coverage']['skipped_counts']['outside_include_directory'] == 1
    assert not report['findings']
    (docs / 'a').mkdir()
    (docs / 'a' / 'page.md').write_text('[bad](missing.md)')
    report = run(project, checks=['links'])
    assert set(report['files']) == {'docs/a/page.md'}
    assert [f['code'] for f in report['findings']] == ['missing-target']


@pytest.mark.parametrize(('directory', 'pattern', 'expected'), [
    ('docs/x/y', 'docs/*/page.md', True),
    ('docs/a', 'docs/a?child/page.md', True),  # '?' can match a slash.
    ('docs/a', 'docs/a[/]child/page.md', True),
    ('docs/]', 'docs/[]]/page.md', True),
    ('docs/[literal', 'docs/[literal/page.md', True),
    ('docs/b', 'docs/[!b]/page.md', False),
    ('docs/x', 'docs/[*]/page.md', False),
    ('docs/a/page.md', 'docs/?/page.md', False),
])
def test_directory_prefix_uses_full_path_fnmatch(directory, pattern, expected):
    from fifan_maintenance.inventory import _directory_may_match
    assert _directory_may_match(directory, [pattern]) is expected


def test_directory_only_include_is_a_completed_zero_even_with_unrelated_link(tmp_path):
    p = tmp_path / 'project'
    (p / 'docs').mkdir(parents=True)
    (p / 'docs/vendor').symlink_to(tmp_path, target_is_directory=True)
    (p / '.fifan-maintenance.json').write_text(json.dumps({'include': ['docs/*/']}))
    report = run(p, checks=['links'])
    assert report['file_coverage']['zero_match'] is True
    assert report['file_coverage']['enumeration_complete'] is True
    assert not report['findings']
