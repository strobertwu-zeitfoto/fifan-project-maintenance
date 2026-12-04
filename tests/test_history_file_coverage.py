import json

from fifan_maintenance.cli import main


def test_history_distinguishes_inventory_budget_from_omitted_index(tmp_path, capsys):
    root, records = tmp_path / 'project', tmp_path / 'records'
    root.mkdir()
    records.mkdir()
    for name in ('a.md', 'b.md'):
        (root / name).write_text(name)
    (root / '.fifan-maintenance.json').write_text('{"max_files":1}')
    state = records / 'state.json'
    assert main(['check', '--project', str(root), '--checks', 'documents', '--files',
                 'a.md', 'b.md', '--state', str(state)]) == 0
    report = json.loads(state.read_text())
    assert set(report['files']) == {'a.md'}
    report.pop('files')
    report.pop('file_coverage', None)
    (records / 'legacy.json').write_text(json.dumps(report))
    capsys.readouterr()
    assert main(['history', '--project', str(root), '--records-dir', str(records)]) == 0
    rows = json.loads(capsys.readouterr().out)['records']
    current = next(row for row in rows if row['path'] == str(state))
    assert current['file_coverage']['declared_not_inventoried_count'] == 1
    a, b = current['files']
    assert a['declared'] and a['inventoried'] and a['treatment'] == 'check_only'
    assert b['declared'] and b['inventoried'] is False and b['treatment'] == 'declared_only'
    legacy = next(row for row in rows if row is not current)
    assert all(row['inventoried'] is None for row in legacy['files'])
    assert legacy['file_coverage']['declared_not_inventoried_count'] is None


def test_default_check_config_is_valid_readonly_history_metadata(tmp_path, capsys):
    root, records = tmp_path / 'project', tmp_path / 'records'
    root.mkdir()
    records.mkdir()
    (root / '.fifan-maintenance.json').write_text('{}')
    (root / 'guide.md').write_text('# Guide')
    assert main(['check', '--project', str(root), '--checks', 'links', '--state', str(records / 'state.json')]) == 0
    capsys.readouterr()
    assert main(['history', '--project', str(root), '--records-dir', str(records)]) == 0
    report = json.loads(capsys.readouterr().out)['records'][0]
    assert report['kind'] == 'report'
    assert {f['path'] for f in report['files'] if f['inventoried']} == {'.fifan-maintenance.json', 'guide.md'}
