"""Directory workflow regressions use real engines and persisted receipts."""
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from fifan_maintenance import directory_archive as archive_engine
from fifan_maintenance import directory_census as census
from fifan_maintenance import directory_common as dc
from fifan_maintenance import directory_workflow as workflow
from fifan_maintenance.cli import main
from fifan_maintenance.project import load_config


@pytest.fixture
def case(tmp_path):
    root, archive, records = [tmp_path / name for name in ('project', 'archive', 'records')]
    for path in (root, archive, records):
        path.mkdir()
    (root / 'history').mkdir()
    (root / 'history/old.bin').write_bytes(b'original\x00\xff\r\n')
    (root / 'README.md').write_text('# Current\n')
    (root / 'closure.md').write_text('Closed synthetic evidence\n')
    data = {'schema_version': 1, 'project_root': str(root), 'scan_roots': ['.'],
            'critical_paths': ['README.md'],
            'reference_sources': [{'path': 'closure.md', 'role': 'historical'},
                                  {'path': 'README.md', 'role': 'current'}],
            'classifications': [{'path': 'history', 'role': 'historical', 'reason': 'closed fixture'}],
            'search': {'exclude': ['history'], 'vscode': True},
            'archive': {'archive_root': str(archive), 'records_dir': str(records),
                        'candidates': ['history'], 'require_no_open_handles': False}}
    profile = dc.load_profile(root, load_config(root), data)
    request = {'schema_version': 1, 'batches': [{'source': 'history', 'destination': 'batch',
        'closure': {'decision': 'closed', 'reason': 'synthetic closed batch', 'evidence': [
            {'path': 'closure.md', 'sha256': hashlib.sha256((root / 'closure.md').read_bytes()).hexdigest()}]}}]}
    return profile, request, archive, records


def second_batch(case):
    profile, request, archive, records = case
    (profile.root / 'history2').mkdir()
    (profile.root / 'history2/other.bin').write_bytes(b'second payload')
    data = copy.deepcopy(profile.data)
    data['archive']['candidates'].append('history2')
    data['classifications'].append({'path': 'history2', 'role': 'historical', 'reason': 'closed fixture'})
    profile = dc.load_profile(profile.root, profile.config, data)
    batch = copy.deepcopy(request['batches'][0])
    batch.update(source='history2', destination='batch2')
    request['batches'].append(batch)
    return profile, request, archive, records


@pytest.mark.parametrize('dynamic', [False, True])
def test_dynamic_resolution_workflow_pilot_restore_and_rearchive(case, dynamic):
    profile, request, archive, records = case
    request['batches'][0]['dynamic_reference_resolutions'] = []
    if dynamic:
        (profile.root / 'consumer.py').write_text('value = f"diagnostic {name}"\n')
        data = copy.deepcopy(profile.data)
        data['reference_sources'].append({'path': 'consumer.py', 'role': 'current'})
        profile = dc.load_profile(profile.root, profile.config, data)
        unknown = next(x for x in census.impact(profile, request)['batches'][0]['unknowns']
                       if x['reason_code'] == 'DYNAMIC_REFERENCE_UNKNOWN')
        resolution = {k: v for k, v in unknown.items() if k != 'reason_code'}
        resolution.update(source='history', reason='Reviewed display-only diagnostic expression',
                          evidence=copy.deepcopy(request['batches'][0]['closure']['evidence']))
        request['batches'][0]['dynamic_reference_resolutions'] = [resolution]
    result = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
    assert result['status'] == 'Passed', result
    receipt = dc.load_artifact(result['workflow_path'])
    item = receipt['batches'][0]
    assert item['pilot_done'] and item['pilot_journal_path'] != item['journal_path']
    assert dc.load_artifact(item['pilot_journal_path'])['state'] == 'Restored'
    assert (archive / 'batch/old.bin').read_bytes() == b'original\x00\xff\r\n'
    restored = workflow.workflow(profile, phase='restore', resume=result['workflow_path'], archive_root=archive, records_dir=records)
    assert restored['status'] == 'Passed' and restored['state'] == 'Restored'
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert not (archive / 'batch').exists()
    rearchived = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
    assert rearchived['status'] == 'Passed', rearchived
    assert rearchived['workflow_path'] != result['workflow_path']
    if dynamic:
        request['batches'][0]['dynamic_reference_resolutions'][0]['sha256'] = '0' * 64
        # Return to the original location before testing rejected authorization.
        assert workflow.workflow(profile, phase='restore', resume=rearchived['workflow_path'],
                                 archive_root=archive, records_dir=records)['status'] == 'Passed'
        rejected = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
        assert rejected['status'] == 'Blocked'
        assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'
        assert not (archive / 'batch').exists()


@pytest.mark.parametrize('window', ['before', 'after'])
@pytest.mark.parametrize('user_edit', [False, True])
def test_search_restore_real_exit_resumes_same_receipt(case, tmp_path, window, user_edit):
    profile, _, _, records = case
    (profile.root / '.vscode').mkdir()
    original_settings = b'{\n "editor.tabSize": 2\n}\n'
    (profile.root / '.vscode/settings.json').write_bytes(original_settings)
    (profile.root / '.ignore').write_bytes(b'# user rules\n')
    initial = workflow.workflow(profile, phase='search', records_dir=records)
    assert initial['status'] == 'Passed', initial
    profile_path = tmp_path / 'profile.json'
    dc.write_artifact(profile_path, profile.data)
    code = r'''
import os, sys
from pathlib import Path
from fifan_maintenance import directory_common as dc, directory_workflow as wf, search_view as s
from fifan_maintenance.project import load_config
profile = dc.load_profile(sys.argv[1], load_config(Path(sys.argv[1])), sys.argv[2])
publish = s._publish
def interrupted(profile, journal, index, direction):
    if direction == 'restore' and sys.argv[5] == 'before':
        os._exit(84)
    result = publish(profile, journal, index, direction)
    if direction == 'restore':
        os._exit(84)
    return result
s._publish = interrupted
wf.workflow(profile, phase='restore', records_dir=sys.argv[3], resume=sys.argv[4])
'''
    child = subprocess.run([sys.executable, '-B', '-c', code, str(profile.root), str(profile_path),
                            str(records), initial['workflow_path'], window], capture_output=True, timeout=20)
    assert child.returncode == 84, child.stderr.decode(errors='replace')
    receipt = dc.load_artifact(initial['workflow_path'])
    journal_path = Path(receipt['search_journal'])
    interrupted = dc.load_artifact(journal_path)
    assert interrupted['state'] == 'Restoring'
    target = profile.root / interrupted['plan']['files'][-1]['path']
    if user_edit:
        target.write_bytes(b'user changes after crash\n')
    result = workflow.workflow(profile, phase='restore', records_dir=records, resume=initial['workflow_path'])
    if user_edit:
        assert result['status'] == 'Blocked'
        assert target.read_bytes() == b'user changes after crash\n'
        assert dc.load_artifact(journal_path)['state'] == 'Restoring'
    else:
        assert result['status'] == 'Passed' and result['state'] == 'Restored', result
        restored_journal = journal_path.read_bytes()
        for _ in range(2):
            again = workflow.workflow(profile, phase='restore', records_dir=records, resume=initial['workflow_path'])
            assert again['status'] == 'Passed' and again['state'] == 'Restored'
            assert journal_path.read_bytes() == restored_journal
        assert dc.load_artifact(journal_path)['operation_id'] == interrupted['operation_id']
        assert (profile.root / '.vscode/settings.json').read_bytes() == original_settings
        assert (profile.root / '.ignore').read_bytes() == b'# user rules\n'
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'


@pytest.mark.parametrize('batch_count', [1, 2])
def test_archive_verification_count_retains_pilot_and_final_cross_batch_checks(case, monkeypatch, batch_count):
    profile, request, archive, records = second_batch(case) if batch_count == 2 else case
    calls = []
    original = archive_engine.verify
    def counted(profile, journal, archive):
        result = original(profile, journal, archive)
        calls.append((journal['operation_id'], result['state'], result['status']))
        return result
    monkeypatch.setattr(archive_engine, 'verify', counted)
    result = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
    assert result['status'] == 'Passed', result
    receipt = dc.load_artifact(result['workflow_path'])
    batch = receipt['batches'][0]
    pilot = dc.load_artifact(batch['pilot_journal_path'])['operation_id']
    final = dc.load_artifact(batch['journal_path'])['operation_id']
    expected = [(pilot, 'Archived', 'Passed'), (pilot, 'Restored', 'Passed'), (final, 'Archived', 'Passed')]
    if batch_count == 2:
        second = dc.load_artifact(receipt['batches'][1]['journal_path'])['operation_id']
        expected += [(second, 'Archived', 'Passed')]
    expected += [(final, 'Archived', 'Passed')]
    if batch_count == 2:
        expected += [(second, 'Archived', 'Passed')]
    assert calls == expected
    assert (archive / 'batch/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert workflow.workflow(profile, phase='restore', resume=result['workflow_path'],
                             archive_root=archive, records_dir=records)['status'] == 'Passed'


def test_restore_same_receipt_when_second_batch_destination_already_exists(case):
    profile, request, archive, records = second_batch(case)
    (archive / 'batch2').mkdir()
    (archive / 'batch2/other.bin').write_bytes(b'preexisting external payload')
    result = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
    assert result['status'] == 'Blocked' and result['reason_code'] == 'DESTINATION_EXISTS'
    path = result['workflow_path']
    receipt = dc.load_artifact(path)
    first, second = receipt['batches']
    assert first['stage'] == 'Archived' and second['stage'] == 'New' and 'journal_path' not in second
    assert result['restore_entry'] == {'phase': 'restore', 'resume': path,
                                       'archive_root': str(archive), 'records_dir': str(records)}
    assert result['batch_summary'] == [
        {'source': 'history', 'recorded_stage': 'Archived', 'verification_status': 'Passed',
         'payload_location': 'Archive', 'payload_path': str(archive / 'batch'), 'journal_path': first['journal_path'],
         'historical_pilot_journal_path': first['pilot_journal_path'], 'recovery': 'ResumeRestore'},
        {'source': 'history2', 'recorded_stage': 'New', 'verification_status': 'Not run',
         'payload_location': 'Unknown', 'recovery': 'NotStarted'},
    ]
    assert (archive / 'batch/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert not (profile.root / 'history/old.bin').exists()
    restored = workflow.workflow(profile, phase='restore', resume=path, archive_root=archive, records_dir=records)
    assert restored['status'] == 'Passed' and restored['state'] == 'Restored', restored
    assert restored['workflow_path'] == path
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert (profile.root / 'history2/other.bin').read_bytes() == b'second payload'
    assert (archive / 'batch2/other.bin').read_bytes() == b'preexisting external payload'
    assert not (archive / 'batch').exists()
    assert dc.load_artifact(first['journal_path'])['state'] == 'Restored'
    assert dc.load_artifact(path)['batches'][1] == second
    restored_first, unstarted_second = restored['batch_summary']
    assert restored_first['payload_location'] == 'Source'
    assert restored_first['payload_path'] == str(profile.root / 'history')
    assert restored_first['recorded_stage'] == restored_first['recovery'] == 'Restored'
    assert unstarted_second == result['batch_summary'][1]
    after_first = dc.load_artifact(path)
    assert 'archive_metrics_artifact' not in after_first
    assert after_first['metrics']['measurement_phase'] == 'restore'
    # Simulate resuming a v1.5.2 receipt after its first successful restore.
    del after_first['metrics']['measurement_phase']
    dc.write_artifact(path, dc.seal(after_first), replace=True)
    again = workflow.workflow(profile, phase='restore', resume=path, archive_root=archive, records_dir=records)
    assert again['batch_summary'] == restored['batch_summary']
    final = dc.load_artifact(path)
    assert final['metrics']['measurement_phase'] == 'restore'
    assert 'archive_metrics_artifact' not in final and not list(Path(path).parent.glob('archive-metrics-*.json'))
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert (archive / 'batch2/other.bin').read_bytes() == b'preexisting external payload'


@pytest.mark.parametrize('phase', ['archive', 'restore'])
@pytest.mark.parametrize(('change', 'reason'), [
    (None, None),
    ('source', 'SOURCE_CHANGED'),
    ('destination', 'DESTINATION_EXISTS'),
    ('staging', 'JOURNAL_INVALID'),
])
def test_resume_prepared_second_batch_after_exit(case, tmp_path, phase, change, reason):
    profile, request, archive, records = second_batch(case)
    profile_path = tmp_path / 'profile.json'
    dc.write_artifact(profile_path, profile.data)
    code = r'''
import json, os, sys
from pathlib import Path
from fifan_maintenance import directory_archive as engine, directory_common as dc, directory_workflow as wf
from fifan_maintenance.project import load_config
root, profile_path, archive, records, request, change = sys.argv[1:]
profile = dc.load_profile(root, load_config(Path(root)), profile_path)
apply, prepare = engine.apply, engine._prepare_locator
def stop_before_journal(profile, plan, *args):
    if plan['batches'][0]['source'] == 'history2' and change != 'staging':
        os._exit(85)
    return apply(profile, plan, *args)
def stop_after_staging(profile, record, index, records):
    prepare(profile, record, index, records)
    if record['plan']['batches'][index]['source'] == 'history2':
        os._exit(85)
engine.apply = stop_before_journal
engine._prepare_locator = stop_after_staging
wf.workflow(profile, phase='archive', request=json.loads(request), archive_root=archive, records_dir=records)
'''
    child = subprocess.run([sys.executable, '-B', '-c', code, str(profile.root), str(profile_path),
                            str(archive), str(records), json.dumps(request), change or 'none'],
                           capture_output=True, timeout=20)
    assert child.returncode == 85, child.stderr.decode(errors='replace')
    path, = records.glob('workflow-*/workflow.json')
    first, second = dc.load_artifact(path)['batches']
    assert (first['stage'], second['stage']) == ('Archived', 'FinalApplying')
    journal = Path(second['journal_path'])
    assert (archive / 'batch/old.bin').read_bytes() == b'original\x00\xff\r\n'
    source = profile.root / 'history2/other.bin'
    source_bytes = b'second payload'
    assert source.read_bytes() == source_bytes
    if change == 'source':
        source_bytes = b'edited after exit'
        source.write_bytes(source_bytes)
    elif change == 'destination':
        (archive / 'batch2').mkdir()
        (archive / 'batch2/unrelated').write_bytes(b'external payload')
    elif change == 'staging':
        stage = records / dc.load_artifact(journal)['progress'][0]['locator']['stage']
        assert (stage / 'ARCHIVED.md').is_file()
        journal.rename(journal.with_suffix('.held'))
        staged = (stage / 'ARCHIVED.md').read_bytes()
        with pytest.raises(dc.DirectoryError) as error:
            archive_engine.apply(profile, dc.load_artifact(second['plan_path']), archive, records)
        assert error.value.reason_code == 'JOURNAL_INVALID'
        assert (stage / 'ARCHIVED.md').read_bytes() == staged and source.read_bytes() == source_bytes
        assert not (archive / 'batch2').exists()
    assert not journal.exists()

    resumed = workflow.workflow(profile, phase=phase, resume=path, archive_root=archive, records_dir=records)
    if reason is None and phase == 'archive':
        assert resumed['status'] == 'Passed' and resumed['completion'] == 'all_archived', resumed
        assert dc.load_artifact(journal)['state'] == 'Archived'
        assert (archive / 'batch2/other.bin').read_bytes() == source_bytes
        assert not source.exists()
        return

    assert source.read_bytes() == source_bytes and not journal.exists()
    assert dc.load_artifact(path)['batches'][1] == second
    if reason is not None:
        assert resumed['status'] == 'Blocked' and resumed['reason_code'] == reason, resumed
        assert resumed['batch_summary'][1]['recovery'] == 'InspectReceipt'
        assert (archive / 'batch/old.bin').read_bytes() == b'original\x00\xff\r\n'
        assert dc.load_artifact(first['journal_path'])['state'] == 'Archived'
        if change == 'destination':
            assert (archive / 'batch2/unrelated').read_bytes() == b'external payload'
        if change == 'staging':
            assert (stage / 'ARCHIVED.md').is_file()
            assert not (archive / 'batch2').exists()
        return

    assert resumed['status'] == 'Passed' and resumed['completion'] == 'all_recovered', resumed
    assert resumed['batch_summary'][1] == {
        'source': 'history2', 'recorded_stage': 'FinalApplying', 'verification_status': 'Passed',
        'payload_location': 'Source', 'payload_path': str(source.parent),
        'journal_path': second['journal_path'], 'recovery': 'NotStarted',
    }
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert not (archive / 'batch').exists() and not (archive / 'batch2').exists()
    assert dc.load_artifact(first['journal_path'])['state'] == 'Restored'
    repeated = workflow.workflow(profile, phase='restore', resume=path, archive_root=archive, records_dir=records)
    assert repeated['status'] == 'Passed' and repeated['batch_summary'] == resumed['batch_summary']


def test_restore_same_receipt_does_not_treat_missing_journal_as_unstarted(case):
    profile, request, archive, records = second_batch(case)
    result = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
    assert result['status'] == 'Passed', result
    path = result['workflow_path']
    receipt = dc.load_artifact(path)
    first, second = receipt['batches']
    journal = Path(second['journal_path'])
    # A complete legacy archive has the original observation but no phase
    # field. Its metrics must survive a blocked restore and its retry.
    archived_metrics = receipt['metrics']
    assert archived_metrics.pop('measurement_phase') == 'archive'
    dc.write_artifact(path, dc.seal(receipt), replace=True)
    journal.rename(journal.with_suffix('.held'))
    restored = workflow.workflow(profile, phase='restore', resume=path, archive_root=archive, records_dir=records)
    assert restored['status'] == 'Blocked' and restored['reason_code'] == 'JOURNAL_INVALID'
    for row, item in zip(restored['batch_summary'], (first, second)):
        assert row['recorded_stage'] == 'Archived' and row['recovery'] == 'InspectReceipt'
        assert row['payload_location'] == 'Unknown' and row['journal_path'] == item['journal_path']
    assert restored['batch_summary'][0]['verification_status'] == 'Not run'
    assert restored['batch_summary'][1]['verification_status'] == 'Unknown'
    assert (archive / 'batch/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert (archive / 'batch2/other.bin').read_bytes() == b'second payload'
    assert dc.load_artifact(path)['batches'] == [first, second]
    journal.with_suffix('.held').rename(journal)
    restored = workflow.workflow(profile, phase='restore', resume=path, archive_root=archive, records_dir=records)
    assert restored['status'] == 'Passed', restored
    restored_receipt = dc.load_artifact(path)
    saved = Path(restored_receipt['archive_metrics_artifact'])
    assert dc.load_artifact(saved) == archived_metrics
    saved_bytes = saved.read_bytes()
    assert restored_receipt['metrics']['measurement_phase'] == 'restore'
    assert restored_receipt['metrics']['archive_increase_bytes'] == 0 < archived_metrics['archive_increase_bytes']
    again = workflow.workflow(profile, phase='restore', resume=path, archive_root=archive, records_dir=records)
    assert again['status'] == 'Passed' and dc.load_artifact(path)['archive_metrics_artifact'] == str(saved)
    assert saved.read_bytes() == saved_bytes and list(saved.parent.glob('archive-metrics-*.json')) == [saved]
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'
    assert (profile.root / 'history2/other.bin').read_bytes() == b'second payload'


@pytest.mark.parametrize('write_output', [False, True])
def test_cli_compact_batch_summary_keeps_actual_status_and_restore_receipt(case, tmp_path, capsys, write_output):
    profile, request, archive, records = second_batch(case)
    (archive / 'batch2').mkdir()
    profile_path, request_path = tmp_path / 'profile.json', tmp_path / 'request.json'
    dc.write_artifact(profile_path, profile.data)
    dc.write_artifact(request_path, request)
    common = ['directory', 'workflow', '--project', str(profile.root), '--profile', str(profile_path),
              '--archive-root', str(archive), '--records-dir', str(records)]
    output = tmp_path / 'full-workflow.json'
    args = ['--phase', 'archive', '--request', str(request_path), '--max-output-bytes', '1024']
    if write_output:
        args.extend(['--output', str(output)])
    assert main(common + args) == 2
    stdout = capsys.readouterr().out
    result = json.loads(stdout)
    assert len(stdout.encode('utf-8')) <= 1024
    assert result['status'] == 'Blocked' and result['state'] == 'NeedsAttention'
    assert result['output_truncated'] is True and result['batch_count'] == 2
    assert result['reason_code'] == 'DESTINATION_EXISTS'
    if write_output:
        assert result['full_output_path'] == str(output)
        full = json.loads(output.read_bytes())
        assert [row['recovery'] for row in full['batch_summary']] == ['ResumeRestore', 'NotStarted']
        assert full['workflow_path'] == result['workflow_path']
    else:
        assert 'full_output_path' not in result and not output.exists()
    assert main(common + ['--phase', 'restore', '--resume', result['workflow_path']]) == 0
    restored = json.loads(capsys.readouterr().out)
    assert restored['batch_summary'][0]['payload_path'] == str(profile.root / 'history')


def test_minimum_output_budget_identifies_the_same_receipt(case, tmp_path, capsys):
    profile, request, archive, records = second_batch(case)
    (archive / 'batch2').mkdir()
    profile_path, request_path = tmp_path / 'profile.json', tmp_path / 'request.json'
    dc.write_artifact(profile_path, profile.data)
    dc.write_artifact(request_path, request)
    args = ['directory', 'workflow', '--project', str(profile.root), '--profile', str(profile_path),
            '--archive-root', str(archive), '--records-dir', str(records)]
    assert main(args + ['--phase', 'archive', '--request', str(request_path), '--max-output-bytes', '128']) == 2
    stdout = capsys.readouterr().out
    result = json.loads(stdout)
    assert len(stdout.encode('utf-8')) <= 128
    assert result['status'] == 'Blocked' and result['output_truncated']
    receipt = records / ('workflow-' + result['operation_id']) / 'workflow.json'
    assert main(args + ['--phase', 'restore', '--resume', str(receipt)]) == 0
    assert (profile.root / 'history/old.bin').read_bytes() == b'original\x00\xff\r\n'


def test_final_archive_check_still_rejects_payload_change_after_immediate_verify(case, monkeypatch):
    profile, request, archive, records = case
    original = workflow._new_archive
    def changed_after_verify(run, batch, item, purpose):
        journal = original(run, batch, item, purpose)
        if purpose == 'FinalApplying':
            (archive / 'batch/old.bin').write_bytes(b'external change after verified apply')
        return journal
    monkeypatch.setattr(workflow, '_new_archive', changed_after_verify)
    result = workflow.workflow(profile, phase='archive', request=request, archive_root=archive, records_dir=records)
    assert result['status'] == 'Blocked' and result['completion'] == 'incomplete'
    assert (archive / 'batch/old.bin').read_bytes() == b'external change after verified apply'
    summary = result['batch_summary'][0]
    assert summary['recorded_stage'] == 'Archived' and summary['verification_status'] == 'Failed'
    assert summary['payload_location'] == 'Unknown' and 'payload_path' not in summary
