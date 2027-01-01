from __future__ import annotations

from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from fifan_maintenance import cleanup_operations as operations
from fifan_maintenance import cleanup_policy as policy
from fifan_maintenance import cleanup_reporting as reporting
from fifan_maintenance import directory_common as dc
from fifan_maintenance.cli import main
from fifan_maintenance.platform_io import os as safe_os
from fifan_maintenance.project import load_config


class WindowsCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = dc.safe_root(Path(temporary.name).resolve())
        self.root, self.quarantine, self.records = [base / name for name in ('project', 'quarantine', 'records')]
        for path in (self.root, self.quarantine, self.records):
            path.mkdir()
        self.source = self.root / 'exports/old'
        self.payload = self.source / 'nested/raw.bin'
        (self.root / 'exports').mkdir()
        self.content = b'\x00\xff\x80 original\r\n'
        self.create_private_payload()
        proof = b'Synthetic prior export completed\n'
        (self.root / 'closed.md').write_bytes(proof)
        (self.root / 'current.md').write_text('Current retained entry\n', encoding='utf-8')
        self.data = {
            'schema_version': 1, 'project_root': str(self.root),
            'scan_roots': ['exports'], 'current': ['current.md'],
            'reference_sources': [{'path': 'current.md', 'role': 'current'}, {'path': 'closed.md', 'role': 'historical'}],
            'candidates': [{'path': 'exports/old', 'kind': 'disposable_output'}],
            'quarantine_root': str(self.quarantine), 'records_dir': str(self.records),
        }
        self.request = {
            'schema_version': 1, 'approval': {'reference': 'Synthetic', 'actions': ['quarantine', 'purge']},
            'items': [{
                'source': 'exports/old', 'kind': 'disposable_output', 'disposition': 'purge',
                'reason': 'Closed synthetic fixture', 'retained': [],
                'closure': {'decision': 'closed', 'reason': 'Finished output',
                            'evidence': [{'path': 'closed.md', 'sha256': hashlib.sha256(proof).hexdigest()}]},
                'loss': {'accepted': True, 'rebuildable': 'Unknown', 'unique_evidence': False,
                         'description': 'Only the exact synthetic output'},
            }],
        }
        self.profile = self.load_profile(require_no_open_handles=False)

    def create_private_payload(self):
        with dc.open_dir(self.root, 'exports') as fd:
            safe_os.mkdir('old', 0o700, dir_fd=fd)
        with dc.open_dir(self.root, 'exports/old') as fd:
            safe_os.mkdir('nested', 0o700, dir_fd=fd)
        self.write_private(self.payload, self.content)

    def write_private(self, path, content):
        rel = path.relative_to(self.root).as_posix()
        with dc.parent_fd(self.root, rel) as (parent, name):
            fd = safe_os.open(name, safe_os.O_WRONLY | safe_os.O_CREAT | safe_os.O_EXCL | safe_os.O_NOFOLLOW,
                              0o600, dir_fd=parent)
            try:
                self.assertEqual(safe_os.write(fd, content), len(content))
            finally:
                safe_os.close(fd)

    def load_profile(self, **overrides):
        return policy.load_profile(self.root, load_config(self.root), {**self.data, **overrides})

    def preview(self):
        return operations.preview(self.profile, self.request, self.quarantine, self.records)

    def apply(self, plan):
        return operations.apply(self.profile, plan, self.quarantine, self.records, approve_plan=plan['fingerprint'])

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows')
    def test_default_open_handle_policy_blocks_before_writes(self):
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.preview(self.load_profile(), self.request, self.quarantine, self.records)
        self.assertEqual(raised.exception.reason_code, 'OPEN_HANDLES_CHECK_UNAVAILABLE')
        self.assertEqual(self.payload.read_bytes(), self.content)
        self.assertEqual(list(self.records.iterdir()), [])
        self.assertEqual(list(self.quarantine.iterdir()), [])

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows ACLs')
    def test_inherited_permissions_do_not_prove_private_journal(self):
        unowned = self.records / 'unowned'
        unowned.mkdir()
        (unowned / 'journal.json').write_text('{}', encoding='utf-8')
        self.set_nonprivate_dacl(unowned / 'journal.json')
        self.set_nonprivate_dacl(unowned)
        with self.assertRaises(dc.DirectoryError) as raised:
            operations._journal_info(unowned, 'journal.json')
        self.assertEqual(raised.exception.reason_code, 'JOURNAL_CHANGED')
        with self.assertRaises(dc.DirectoryError) as raised:
            operations._private_owner(unowned)
        self.assertEqual(raised.exception.reason_code, 'OWNERSHIP_CHANGED')

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows ACLs')
    def test_nonprivate_nested_payload_blocks_quarantine(self):
        unowned = self.payload.with_name('unowned.bin')
        unowned.write_bytes(b'synthetic public payload')
        self.set_nonprivate_dacl(unowned)
        with self.assertRaises(dc.DirectoryError) as raised:
            self.preview()
        self.assertEqual(raised.exception.reason_code, 'PAYLOAD_PRIVACY_UNPROVEN')
        self.assertEqual(unowned.read_bytes(), b'synthetic public payload')
        self.assertEqual(list(self.quarantine.iterdir()), [])
        self.assertEqual(list(self.records.iterdir()), [])

    def set_nonprivate_dacl(self, path):
        import ctypes as ct
        from ctypes import wintypes as wt

        advapi = ct.WinDLL('advapi32', use_last_error=True)
        make_descriptor = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
        make_descriptor.argtypes = [wt.LPCWSTR, wt.DWORD, ct.POINTER(ct.c_void_p), ct.POINTER(wt.DWORD)]
        make_descriptor.restype = wt.BOOL
        set_security = advapi.SetFileSecurityW
        set_security.argtypes = [wt.LPCWSTR, wt.DWORD, ct.c_void_p]
        set_security.restype = wt.BOOL
        local_free = ct.WinDLL('kernel32').LocalFree
        local_free.argtypes, local_free.restype = [ct.c_void_p], ct.c_void_p
        descriptor = ct.c_void_p()
        if not make_descriptor('D:P(A;OICI;FA;;;OW)(A;OICI;FR;;;BU)', 1, ct.byref(descriptor), None):
            raise ct.WinError(ct.get_last_error())
        try:
            if not set_security(str(path), 0x80000004, descriptor):  # PROTECTED_DACL | DACL_SECURITY_INFORMATION
                raise ct.WinError(ct.get_last_error())
        finally:
            local_free(descriptor)

    def test_cli_rejects_output_below_declared_quarantine_without_traversing_output(self):
        profile = self.root.parent / 'profile.json'
        profile.write_text(json.dumps(self.data), encoding='utf-8')
        nested = self.quarantine / 'existing'
        nested.mkdir()
        output = nested / 'report.json'
        canonical = dc.canonical_destination

        def observe(path, *args, **kwargs):
            self.assertFalse(Path(path).is_relative_to(self.quarantine))
            return canonical(path, *args, **kwargs)

        stderr = io.StringIO()
        with patch.object(dc, 'canonical_destination', side_effect=observe), redirect_stderr(stderr):
            code = main(['cleanup', 'inspect', '--project', str(self.root),
                         '--profile', str(profile), '--output', str(output)])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(stderr.getvalue())['reason_code'], 'OUTPUT_INSIDE_QUARANTINE')
        self.assertEqual(list(nested.iterdir()), [])

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows alternate data streams')
    def test_quarantine_rejects_file_and_directory_streams(self):
        for obj in (self.payload, self.payload.parent):
            with self.subTest(path=obj.name):
                stream = Path(str(obj) + ':fifan-fixture')
                stream.write_bytes(b'synthetic ADS outside the default stream')
                try:
                    with self.assertRaises(dc.DirectoryError) as raised:
                        self.preview()
                    self.assertEqual(raised.exception.reason_code, 'PAYLOAD_ADS_PRESENT')
                    self.assertEqual(stream.read_bytes(), b'synthetic ADS outside the default stream')
                    self.assertEqual(list(self.quarantine.iterdir()), [])
                    self.assertEqual(list(self.records.iterdir()), [])
                finally:
                    stream.unlink()

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows alternate data streams')
    def test_unverified_stream_inventory_blocks_before_writes(self):
        with patch.object(operations, 'require_no_windows_ads', side_effect=OSError('stream query unavailable')):
            with self.assertRaises(dc.DirectoryError) as raised:
                self.preview()
        self.assertEqual(raised.exception.reason_code, 'PAYLOAD_STREAMS_UNVERIFIED')
        self.assertEqual(self.payload.read_bytes(), self.content)
        self.assertEqual(list(self.quarantine.iterdir()), [])
        self.assertEqual(list(self.records.iterdir()), [])

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows alternate data streams')
    def test_approved_purge_rechecks_streams_before_any_deletion(self):
        quarantine_plan = self.preview()
        held = self.apply(quarantine_plan)
        plan = operations.purge_preview(self.profile, held, self.quarantine, self.records)
        container = self.quarantine / quarantine_plan['items'][0]['quarantine_relative']
        other = container / 'nested/raw.bin'
        stream = Path(str(container / 'nested') + ':fifan-late')
        stream.write_bytes(b'late stream')
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.purge(self.profile, plan, self.quarantine, self.records, approve_plan=plan['fingerprint'])
        self.assertIn(raised.exception.reason_code, ('PAYLOAD_ADS_PRESENT', 'SOURCE_CHANGED'))
        self.assertEqual(other.read_bytes(), self.content)
        self.assertEqual(stream.read_bytes(), b'late stream')
        self.assertFalse(any(item['removed'] for item in operations.load_record_metadata(
            self.profile, held['journal_path'], self.records)['items']))

    @unittest.skipUnless(os.name == 'nt', 'requires native Windows read-only attribute')
    def test_readonly_member_blocks_entire_purge_and_legacy_purge_plan(self):
        readonly = self.payload.with_name('z.bin')
        self.write_private(readonly, b'losing this file is not the test')
        readonly.chmod(stat.S_IREAD)
        quarantine_plan = self.preview()
        held = self.apply(quarantine_plan)
        container = self.quarantine / quarantine_plan['items'][0]['quarantine_relative'] / 'nested'
        journal = Path(held['journal_path'])
        receipt = journal.read_bytes()
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.purge_preview(self.profile, held, self.quarantine, self.records)
        self.assertEqual(raised.exception.reason_code, 'PURGE_READ_ONLY')
        # Emulate an older purge planner that accepted the same sealed manifest.
        with patch.object(operations, '_reject_windows_readonly'):
            old_plan = operations.purge_preview(self.profile, held, self.quarantine, self.records)
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.purge(self.profile, old_plan, self.quarantine, self.records, approve_plan=old_plan['fingerprint'])
        self.assertEqual(raised.exception.reason_code, 'PURGE_READ_ONLY')
        self.assertEqual(journal.read_bytes(), receipt)
        self.assertEqual((container / 'raw.bin').read_bytes(), self.content)
        self.assertEqual((container / 'z.bin').read_bytes(), b'losing this file is not the test')

    def test_nested_quarantine_restore_and_records_history(self):
        before = dc.stat_entry(self.root, 'exports/old/nested/raw.bin')
        plan = self.preview()
        if os.name == 'nt':
            self.assertEqual(plan['items'][0]['open_handles']['status'], 'Unknown')
        self.assertEqual([entry['path'] for entry in plan['items'][0]['manifest']['entries']],
                         ['.', 'nested', 'nested/raw.bin'])
        journal = self.apply(plan)
        location = plan['items'][0]['quarantine_relative'] + '/nested/raw.bin'
        held = dc.stat_entry(self.quarantine, location)
        self.assertEqual((before.st_dev, before.st_ino), (held.st_dev, held.st_ino))
        self.assertFalse(self.source.exists())
        self.assertEqual((self.quarantine / location).read_bytes(), self.content)
        self.assertEqual(reporting.history(self.profile, self.records)['status'], 'Passed')
        restore = operations.restore_preview(self.profile, journal, self.quarantine, self.records)
        self.source.mkdir()
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.restore(self.profile, restore, self.quarantine, self.records, approve_plan=restore['fingerprint'])
        self.assertEqual(raised.exception.reason_code, 'SOURCE_OCCUPIED')
        self.assertEqual((self.quarantine / location).read_bytes(), self.content)
        self.source.rmdir()
        journal = operations.recover(self.profile, journal['journal_path'], self.quarantine, self.records,
                                     approve_plan=restore['fingerprint'])
        self.assertEqual(journal['state'], 'Restored')
        self.assertEqual(self.payload.read_bytes(), self.content)
        after = dc.stat_entry(self.root, 'exports/old/nested/raw.bin')
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        self.assertEqual(operations.verify(self.profile, journal, self.quarantine, self.records)['status'], 'Passed')

    def test_purge_requires_separate_approval_and_recovers_pending_delete(self):
        held = self.apply(self.preview())
        plan = operations.purge_preview(self.profile, held, self.quarantine, self.records)
        kwargs = (self.profile, plan, self.quarantine, self.records)
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.purge(*kwargs, approve_plan=held['quarantine_plan']['fingerprint'])
        self.assertEqual(raised.exception.reason_code, 'APPROVAL_REQUIRED')
        with patch.object(operations, '_ack_delete', side_effect=RuntimeError('synthetic journal interruption')):
            with self.assertRaisesRegex(RuntimeError, 'synthetic journal interruption'):
                operations.purge(*kwargs, approve_plan=plan['fingerprint'])
        pending = operations.load_record_metadata(self.profile, held['journal_path'], self.records)
        self.assertEqual(pending['state'], 'PartiallyPurged')
        self.assertEqual(pending['intent']['action'], 'unlink')
        recovery = (self.profile, held['journal_path'], self.quarantine, self.records)
        with self.assertRaises(dc.DirectoryError) as raised:
            operations.recover(*recovery)
        self.assertEqual(raised.exception.reason_code, 'APPROVAL_REQUIRED')
        purged = operations.recover(*recovery, approve_purge=plan['fingerprint'])
        self.assertEqual(purged['state'], 'Purged')
        self.assertEqual(sorted(purged['items'][0]['removed']), [0, 1, 2])
        self.assertEqual(purged['items'][0]['removal_evidence']['2'], 'observed_missing_after_intent')
        self.assertEqual(operations.verify(self.profile, purged, self.quarantine, self.records)['status'], 'Passed')
        self.assertEqual(operations.restore_preview(self.profile, purged, self.quarantine, self.records)['status'], 'Blocked')


if __name__ == '__main__':
    unittest.main()
