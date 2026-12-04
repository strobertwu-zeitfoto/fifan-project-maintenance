"""The compare CLI checks the report binding before touching plan participants."""
import json

import pytest

from fifan_maintenance import changes, cli, engine, preview_policy
from fifan_maintenance.project import load_config


@pytest.fixture
def project(tmp_path):
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'a.md').write_text('old')
    (root / 'b.md').write_text('ref')
    return root


def request(path='a.md', old='old'):
    return {'operations': [{'type': 'replace', 'path': path, 'old': old, 'new': 'new'}]}


def baseline(project, tmp_path, capsys, options, checks='links'):
    path = tmp_path / 'before.json'
    assert cli.main(['check', '--project', str(project), '--state', str(path),
                     '--checks', checks, *options]) in (0, 1)
    capsys.readouterr()
    return path


def plan_file(project, tmp_path, req):
    path = tmp_path / 'plan.json'
    path.write_text(json.dumps(changes.preview(project, req, load_config(project))))
    return path


def compare(project, before, plan, capsys, options, expected):
    result = cli.main(['compare', '--project', str(project),
                       '--before', str(before), '--plan', str(plan), *options])
    output = capsys.readouterr()
    assert result == expected, (output.out, output.err)
    return json.loads(output.err if expected == 2 else output.out)


def profile(tmp_path, **fields):
    path = tmp_path / 'profile.json'
    path.write_text(json.dumps({'schema_version': 1, **fields}))
    return ['--task-profile', str(path)]


@pytest.mark.parametrize('participant', ['source', 'reference-as-source', 'guard', 'destination'])
def test_all_plan_roles_checked_before_first_body(project, tmp_path, capsys, monkeypatch, participant):
    options = ['--files', 'a.md']
    if participant == 'reference-as-source':
        options += ['--reference-bodies', 'b.md']
    req = request()
    if participant in ('source', 'reference-as-source'):
        req['operations'] += request('b.md', 'ref')['operations']
    elif participant == 'guard':
        req.update(version=2, guards=[{'kind': 'snippet', 'path': 'b.md', 'value': 'ref'}])
    else:
        # The base plan backend permits an excluded destination, the candidate
        # inspection still observes the task's project protection.
        (project / '.fifan-maintenance.json').write_text(json.dumps({'exclude': ['private/**']}))
        req = {'operations': [{'type': 'move', 'path': 'a.md', 'destination': 'private/new.md'}]}
    before = baseline(project, tmp_path, capsys, options)
    plan = plan_file(project, tmp_path, req)
    monkeypatch.setattr(changes, '_read', lambda *args: pytest.fail('premature plan body read'))
    monkeypatch.setattr(engine, 'collect', lambda *args: pytest.fail('premature inventory'))
    blocked = compare(project, before, plan, capsys, options, 2)
    assert blocked['reason_code'] == ('PROTECTED_PATH' if participant == 'destination' else 'BODY_NOT_AUTHORIZED')


@pytest.mark.parametrize('alter', ['omit-files', 'wrong-files', 'root', 'config', 'budget'])
def test_baseline_mismatch_rejects_before_plan_or_directory_walk(project, tmp_path, capsys, monkeypatch, alter):
    options = ['--files', 'a.md']
    before = baseline(project, tmp_path, capsys, options)
    plan = plan_file(project, tmp_path, request())
    if alter == 'omit-files':
        options = []
    elif alter == 'wrong-files':
        options = ['--files', 'b.md']
    elif alter == 'root':
        data = json.loads(before.read_text())
        data['root'] = str(tmp_path)
        before.write_text(json.dumps(data))
    elif alter == 'config':
        (project / '.fifan-maintenance.json').write_text(json.dumps({'paragraph_max_chars': 987}))
    else:
        options = profile(tmp_path, sources=['a.md'], budgets={'max_total_bytes': 9})
    monkeypatch.setattr(changes, 'overlay', lambda *a, **kw: pytest.fail('plan ran before binding'))
    monkeypatch.setattr(engine, 'collect', lambda *a: pytest.fail('inventory ran before binding'))
    result = compare(project, before, plan, capsys, options, 2)
    assert result['reason_code'] == 'REPORT_BINDING_MISMATCH'


def test_valid_guard_reads_reference_without_granting_source_rights(project, tmp_path, capsys):
    options = ['--files', 'a.md', '--reference-bodies', 'b.md']
    before = baseline(project, tmp_path, capsys, options)
    req = {**request(), 'version': 2, 'guards': [{'kind': 'snippet', 'path': 'b.md', 'value': 'ref'}]}
    plan = plan_file(project, tmp_path, req)
    assert compare(project, before, plan, capsys, options, 0)['compatible'] is True


def test_overlay_reread_debits_same_file_twice(project, tmp_path, capsys, monkeypatch):
    options = profile(tmp_path, sources=['a.md'], budgets={'max_total_bytes': 5})
    before = baseline(project, tmp_path, capsys, options)
    plan = plan_file(project, tmp_path, request())
    authorize = preview_policy.authorize_read
    allowed = []

    def observe(root, path, size):
        result = authorize(root, path, size)
        if result:
            allowed.append((path, size))
        return result

    monkeypatch.setattr(preview_policy, 'authorize_read', observe)
    monkeypatch.setattr(engine, 'collect', lambda *a: pytest.fail('scan after exhausted overlay budget'))
    assert compare(project, before, plan, capsys, options, 2)['reason_code'] == 'BUDGET_EXHAUSTED'
    assert allowed == [('a.md', 3)]


def test_candidate_inventory_and_real_workers_share_overlay_budget(project, tmp_path, capsys, monkeypatch):
    # Physical reads total 12 bytes for operation and guards, then three in
    # inventory and three in documents. Links still has six logical bytes
    # available to inspect the candidate, but cannot reread b from disk.
    options = profile(tmp_path, sources=['a.md', 'b.md'], budgets={'max_total_bytes': 18})
    before = baseline(project, tmp_path, capsys, options, checks='documents,links')
    guards = [{'kind': 'snippet', 'path': 'b.md', 'value': value} for value in ('ref', 'ef')]
    plan = plan_file(project, tmp_path, {**request(), 'version': 2, 'guards': guards})
    calls = []
    run_worker = engine.run_bounded

    def observe(command, **kwargs):
        state = json.loads(kwargs['input'])['read_policy']
        proc = run_worker(command, **kwargs)
        result = json.loads(proc.stdout)
        calls.append((command[-1], state['read_bytes'], result['physical_io']['bytes'], result['status']))
        return proc

    monkeypatch.setattr(engine, 'run_bounded', observe)
    result = compare(project, before, plan, capsys, options, 0)
    assert result['status'] == 'Unknown'
    assert calls == [('documents', 15, 3, 'Passed'), ('links', 18, 0, 'Unknown')]


def test_missing_worker_usage_stops_next_check(project, tmp_path, capsys, monkeypatch):
    from subprocess import TimeoutExpired

    options = ['--files', 'a.md']
    before = baseline(project, tmp_path, capsys, options, checks='documents,links')
    plan = plan_file(project, tmp_path, request())
    calls = []

    def timeout(command, **kwargs):
        calls.append(command[-1])
        raise TimeoutExpired(command, 15)

    monkeypatch.setattr(engine, 'run_bounded', timeout)
    assert compare(project, before, plan, capsys, options, 2)['reason_code'] == 'WORKER_USAGE_UNKNOWN'
    assert calls == ['documents']


def test_state_and_plan_preserve_source_fingerprint(project, tmp_path, capsys, monkeypatch):
    import hashlib

    options = ['--files', 'a.md']
    before = baseline(project, tmp_path, capsys, options)
    plan = plan_file(project, tmp_path, request())
    source = json.loads(before.read_text())['files']['a.md']
    assert source['sha256'] == json.loads(plan.read_text())['operations'][0]['before_sha256']
    assert source['sha256'] == hashlib.sha256(b'old').hexdigest()
    (project / 'a.md').write_text('old!')  # Still matches the patch, but differs from the sealed file.
    monkeypatch.setattr(engine, 'collect', lambda *args: pytest.fail('candidate scanned with a stale source'))
    assert compare(project, before, plan, capsys, options, 2)['reason_code'] == 'SOURCE_CHANGED'


@pytest.mark.parametrize('options', [[], ['--files', 'a.md']])
def test_standalone_check_time_budget_can_be_repeated(project, tmp_path, capsys, options):
    options = [*options, '--max-seconds', '7']
    before = baseline(project, tmp_path, capsys, options)
    plan = plan_file(project, tmp_path, request())
    assert compare(project, before, plan, capsys, options, 0)['compatible']
    assert compare(project, before, plan, capsys, [*options[:-1], '6'], 2)['reason_code'] == 'REPORT_BINDING_MISMATCH'


@pytest.mark.parametrize('material', ['before', 'plan', 'after'])
def test_comparison_materials_reject_in_project_body_before_read(project, tmp_path, capsys, monkeypatch, material):
    before = baseline(project, tmp_path, capsys, ['--files', 'a.md'])
    plan = plan_file(project, tmp_path, request())
    directory_alias = tmp_path / 'linked-project'
    directory_alias.symlink_to(project, target_is_directory=True)
    inside = directory_alias / 'b.md'
    original = cli.read_bytes

    def guarded(root, name, *args, **kwargs):
        assert not (root == project and name == 'b.md')
        return original(root, name, *args, **kwargs)

    monkeypatch.setattr(cli, 'read_bytes', guarded)
    second = '--after' if material == 'after' else '--plan'
    result = cli.main(['compare', '--project', str(project), '--files', 'a.md', '--before',
                       str(inside if material == 'before' else before), second,
                       str(plan if material == 'before' else inside)])
    assert result == 2
    assert json.loads(capsys.readouterr().err)['status'] == 'Blocked'
