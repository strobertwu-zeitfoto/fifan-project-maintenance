"""Portable synthetic directory scenarios, including native Windows paths and pipes."""
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from fifan_maintenance import directory_archive as archive
from fifan_maintenance import directory_census as census
from fifan_maintenance import directory_common as dc
from fifan_maintenance import file_xattrs
from fifan_maintenance import search_view as search
from fifan_maintenance.cli import main


class DirectoryMaintenance(unittest.TestCase):
    def setUp(self):
        material = tempfile.TemporaryDirectory()
        self.addCleanup(material.cleanup)
        self.base = Path(material.name).resolve()
        self.root, self.archive, self.records = (self.base / name for name in ('项目 data', 'archive', 'records'))
        self.folder = self.root / '历史/子目录'
        self.folder.mkdir(parents=True)
        self.archive.mkdir()
        self.records.mkdir()
        self.payload = b'original\r\n\x00\xff'
        (self.folder / '数据.bin').write_bytes(self.payload)
        (self.root / '指南.md').write_bytes(b'# Current\n')
        evidence = b'Closed fixture\n'
        (self.root / 'closed.md').write_bytes(evidence)
        self.data = {'schema_version': 1, 'project_root': str(self.root), 'critical_paths': ['指南.md'],
                     'reference_sources': [{'path': '指南.md', 'role': 'current'},
                                           {'path': 'closed.md', 'role': 'historical'}],
                     'classifications': [{'path': '历史', 'role': 'historical', 'reason': 'closed fixture'}],
                     'search': {'exclude': ['历史'], 'vscode': True},
                     'archive': {'archive_root': str(self.archive), 'records_dir': str(self.records),
                                 'candidates': ['历史'], 'require_no_open_handles': False}}
        self.request = {'schema_version': 1, 'batches': [
            {'source': '历史', 'destination': 'batch/历史', 'closure': {'decision': 'closed',
                'reason': 'synthetic evidence', 'evidence': [
                    {'path': 'closed.md', 'sha256': hashlib.sha256(evidence).hexdigest()}]}}]}
        self.profile = dc.load_profile(self.root, {}, self.data)

    def cli(self, action, *args):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(['directory', action, '--project', str(self.root),
                         '--profile', str(self.base / 'profile.json'), *map(str, args)])
        return code, json.loads(output.getvalue() or errors.getvalue())

    def test_cli_rejects_archive_and_private_record_outputs_before_mutation(self):
        request, plan_path = self.base / 'request.json', self.records / 'plan.json'
        dc.write_artifact(self.base / 'profile.json', self.data)
        dc.write_artifact(request, self.request)
        grants = ('--archive-root', self.archive, '--records-dir', self.records)
        code, result = self.cli('archive-preview', '--request', request, '--plan', plan_path, *grants)
        self.assertEqual(code, 0, result)
        plan = dc.load_artifact(plan_path)
        before = plan_path.read_bytes()
        for target in (self.archive / 'batch/历史/子目录/数据.bin',
                       self.records / (plan['operation_id'] + '.directory.json'),
                       self.records / (plan['operation_id'] + '.DIRECTORY.JSON'),
                       self.records / 'workflow-future/workflow.json'):
            with self.subTest(target=target):
                code, result = self.cli('apply', '--plan', plan_path, '--output', target, *grants)
                self.assertEqual((code, result.get('reason_code')), (2, 'OUTPUT_INPUT_CONFLICT'))
                self.assertEqual((self.folder / '数据.bin').read_bytes(), self.payload)
                self.assertFalse(list(self.archive.iterdir()))
                self.assertEqual(list(self.records.iterdir()), [plan_path])
                self.assertEqual(plan_path.read_bytes(), before)
        report = self.records / 'workflow-public-report.json'
        code, result = self.cli('census', '--output', report)
        self.assertEqual(code, 0, result)
        self.assertGreater(json.loads(report.read_bytes())['file_count'], 0)

    @unittest.skipUnless(shutil.which('rg'), 'native ripgrep is unavailable')
    def test_cli_bound_search_journal_cannot_be_replaced_via_copy(self):
        data = copy.deepcopy(self.data)
        del data['archive']['records_dir']
        dc.write_artifact(self.base / 'profile.json', data)
        plan = self.base / 'search-plan.json'
        code, result = self.cli('search-preview', '--plan', plan)
        self.assertEqual(code, 0, result)
        code, result = self.cli('apply', '--plan', plan, '--records-dir', self.records)
        self.assertEqual(code, 0, result)
        journal = Path(result['journal_path'])
        original = journal.read_bytes()
        copied = self.base / journal.name
        copied.write_bytes(original)
        restore_plan = self.base / 'restore-plan.json'
        report = self.base / 'report.json'

        for action, args in (('verify', ()),
                             ('restore-preview', ('--plan', restore_plan)),
                             ('recover', ('--records-dir', self.records)),
                             ('workflow', ('--phase', 'restore', '--records-dir', self.records)),
                             ('locate', ('--original', '历史'))):
            with self.subTest(action=action):
                code, result = self.cli(action, '--journal', copied, '--output', report, *args)
                self.assertEqual((code, result.get('reason_code')), (2, 'JOURNAL_INVALID'))
        code, result = self.cli('verify', '--journal', copied, '--output', journal)
        self.assertEqual((code, result.get('reason_code')), (2, 'OUTPUT_INPUT_CONFLICT'))
        code, result = self.cli('restore-preview', '--journal', copied, '--plan', journal)
        self.assertEqual((code, result.get('reason_code')), (2, 'OUTPUT_INPUT_CONFLICT'))
        self.assertEqual(journal.read_bytes(), original)
        self.assertEqual(copied.read_bytes(), original)
        self.assertFalse(restore_plan.exists())
        self.assertFalse(report.exists())

        code, result = self.cli('restore-preview', '--journal', journal, '--plan', restore_plan)
        self.assertEqual(code, 0, result)
        code, result = self.cli('restore', '--plan', restore_plan, '--records-dir', self.records,
                                '--output', journal)
        self.assertEqual((code, result.get('reason_code')), (2, 'OUTPUT_INPUT_CONFLICT'))
        self.assertEqual(journal.read_bytes(), original)
        self.assertTrue((self.root / '.ignore').is_file())
        code, result = self.cli('restore', '--plan', restore_plan, '--records-dir', self.records)
        self.assertEqual((code, result['state']), (0, 'Restored'))

    def test_census_archive_resume_and_restore(self):
        result = census.census(self.profile)
        self.assertTrue(result['coverage']['complete'])
        self.assertIn('历史/子目录/数据.bin', {item['path'] for item in result['top_files']})
        plan = archive.archive_preview(self.profile, self.request, self.archive, self.records)
        if sys.platform == 'win32':
            self.assertEqual(plan['batches'][0]['open_handles']['status'], 'Unknown')
        rename = dc.rename_noreplace

        def interrupt(*args):
            rename(*args)
            raise KeyboardInterrupt()

        with patch.object(dc, 'rename_noreplace', interrupt), self.assertRaises(KeyboardInterrupt):
            archive.apply(self.profile, plan, self.archive, self.records)
        journal, = self.records.glob('*.directory.json')
        result = archive.recover(self.profile, journal, self.archive, self.records)
        self.assertEqual(result['state'], 'Archived')
        self.assertEqual((self.archive / 'batch/历史/子目录/数据.bin').read_bytes(), self.payload)
        self.assertTrue((self.root / '历史/ARCHIVED.md').is_file())
        self.assertEqual(archive.verify(self.profile, journal, self.archive)['status'], 'Passed')
        restore_plan = archive.restore_preview(self.profile, journal, self.archive)
        self.assertEqual(archive.restore(self.profile, restore_plan, self.archive, self.records)['state'], 'Restored')
        self.assertEqual((self.folder / '数据.bin').read_bytes(), self.payload)
        self.assertFalse((self.archive / 'batch/历史').exists())

    def test_no_replace_preserves_both_directories(self):
        clash = self.archive / 'existing'
        clash.mkdir()
        sentinel = clash / 'existing.bin'
        sentinel.write_bytes(b'keep')
        with self.assertRaises(dc.DirectoryError) as error:
            dc.rename_noreplace(self.root, '历史', self.archive, 'existing')
        self.assertEqual(error.exception.reason_code, 'DESTINATION_EXISTS')
        self.assertEqual(sentinel.read_bytes(), b'keep')
        self.assertEqual((self.folder / '数据.bin').read_bytes(), self.payload)

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows path and occupancy policy')
    def test_windows_absolute_reference_and_occupancy_fail_closed(self):
        data = copy.deepcopy(self.data)
        data['archive']['require_no_open_handles'] = True
        profile = dc.load_profile(self.root, {}, data)
        with self.assertRaises(dc.DirectoryError) as error:
            archive.archive_preview(profile, self.request, self.archive, self.records)
        self.assertEqual(error.exception.reason_code, 'OPEN_HANDLES_CHECK_UNAVAILABLE')

        target = self.folder / '数据.bin'
        for token in (target.as_uri(), target.as_posix(), str(target)):
            with self.subTest(token=token):
                self.assertIn('历史/子目录/数据.bin', census._reference_keys(profile, '指南.md', token))
        (self.root / '指南.md').write_bytes(('[current](' + target.as_uri() + ')\n').encode('utf-8'))
        result = census.impact(profile, self.request)
        self.assertFalse(result['batches'][0]['eligible'])
        self.assertFalse(list(self.records.iterdir()))

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows aliases and streams')
    def test_windows_alias_and_existing_config_stream_are_never_written(self):
        exact = self.root / 'Exact'
        exact.mkdir()
        with self.assertRaises(dc.DirectoryError) as error:
            dc.validate_path_spelling(self.root, 'exact')
        self.assertEqual(error.exception.reason_code, 'PATH_ALIAS')
        config = self.root / '.ignore'
        config.write_bytes(b'# existing\n')
        stream = Path(str(config) + ':fixture')
        stream.write_bytes(b'private stream')
        with self.assertRaisesRegex(ValueError, 'alternate data streams'):
            search.search_preview(self.profile)
        self.assertEqual(config.read_bytes(), b'# existing\n')
        self.assertEqual(stream.read_bytes(), b'private stream')
        self.assertFalse(list(self.records.iterdir()))

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows permissions')
    def test_readonly_config_is_rejected_by_preview(self):
        config = self.root / '.ignore'
        original = b'# existing\r\n'
        config.write_bytes(original)
        config.chmod(stat.S_IREAD)
        self.addCleanup(config.chmod, stat.S_IWRITE)
        with self.assertRaises(dc.DirectoryError) as error:
            search.search_preview(self.profile)
        self.assertEqual(error.exception.reason_code, 'PROTECTED_PATH')
        self.assertEqual(config.read_bytes(), original)
        self.assertFalse(list(self.records.iterdir()))

    @unittest.skipUnless(sys.platform == 'win32' and shutil.which('rg'), 'native Windows ACL and ripgrep')
    def test_search_checks_restrictive_acl_before_candidate_write_and_recovers(self):
        (self.root / '.vscode').mkdir()
        config = self.root / '.vscode/settings.json'
        original = b'{ "privateValue": "synthetic value" }\r\n'
        config.write_bytes(original)
        system = Path(os.environ['SystemRoot']) / 'System32'
        process_options = {'capture_output': True, 'check': True, 'timeout': 10,
                           'creationflags': subprocess.CREATE_NO_WINDOW}
        identity = subprocess.run([system / 'whoami.exe', '/user', '/fo', 'csv', '/nh'], **process_options)
        sid = re.search(rb'S-1-(?:[0-9]+-)*[0-9]+', identity.stdout)
        self.assertIsNotNone(sid)
        subprocess.run([system / 'icacls.exe', config, '/inheritance:r',
                        '/grant:r', '*' + sid[0].decode('ascii') + ':M'], **process_options)

        observed_sizes = []
        compare = file_xattrs.copy_xattrs

        def check_then_interrupt(source, candidate, limit):
            observed_sizes.append(os.fstat(candidate).st_size)
            try:
                compare(source, candidate, limit)
            except ValueError as error:
                if 'Windows permissions' in str(error):
                    raise KeyboardInterrupt() from error
                raise

        plan = search.search_preview(self.profile)
        with patch.object(file_xattrs, 'copy_xattrs', check_then_interrupt), self.assertRaises(KeyboardInterrupt):
            search.apply(self.profile, plan, self.records)
        self.assertEqual(observed_sizes, [0])
        self.assertEqual(config.read_bytes(), original)
        self.assertFalse(list(self.root.rglob('.fifan-search-*.tmp')))
        journal, = self.records.glob('*.directory.json')
        result = search.recover(self.profile, journal, self.records)
        self.assertEqual(result['state'], 'Recovered', result.get('reason_code'))
        self.assertFalse((self.root / '.ignore').exists())
        self.assertEqual(config.read_bytes(), original)

    @unittest.skipUnless(shutil.which('rg'), 'native ripgrep is unavailable')
    def test_native_rg_apply_verify_and_restore(self):
        (self.root / '.vscode').mkdir()
        original = b'{\r\n // keep exact bytes\r\n "editor.tabSize": 4,\r\n}\r\n'
        settings = self.root / '.vscode/settings.json'
        settings.write_bytes(original)
        plan = search.search_preview(self.profile)
        result = search.apply(self.profile, plan, self.records)
        self.assertEqual(result['state'], 'Applied', result.get('reason_code'))
        self.assertEqual(result['validation']['hidden_files'], 1)
        self.assertIn(b'search.exclude', settings.read_bytes())
        journal = result['journal_path']
        self.assertEqual(search.verify(self.profile, journal)['status'], 'Passed')
        restore_plan = search.restore_preview(self.profile, journal)
        result = search.restore(self.profile, restore_plan, self.records)
        self.assertEqual(result['state'], 'Restored', result.get('reason_code'))
        self.assertEqual(settings.read_bytes(), original)
        self.assertFalse((self.root / '.ignore').exists())
