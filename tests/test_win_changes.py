"""Small synthetic file-change checks runnable on a native host with unittest."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fifan_maintenance import changes, sessions


class FileChanges(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.project = self.base / 'project'
        self.project.mkdir()
        self.records = self.base / 'records'
        self.readme = self.project / '说明.md'
        self.original = '第一行\r\n第二行\r\n'.encode('utf-8')
        self.updated = '新内容\r\n第二行\r\n'.encode('utf-8')
        self.readme.write_bytes(self.original)
        (self.project / 'old.md').write_bytes(b'archive me')
        self.config = {'protected': ['private']}
        self.replace = {'type': 'replace', 'path': self.readme.name, 'old': '第一行', 'new': '新内容'}
        self.snapshot = {'kind': 'snapshot', 'path': self.readme.name, 'destination': 'history/keep/说明.md',
                         'expected_sha256': changes._hash(self.original),
                         'origin': {'reference_base': '.', 'classification_basis': 'Synthetic archived original'}}
        self.move = {'type': 'move', 'path': 'old.md', 'destination': 'history/moved/old.md'}

    def plan(self, *operations):
        return changes.preview(self.project, {'version': 2, 'operations': list(operations)}, self.config)

    def manifest(self, *journals):
        value = {'schema_version': 1, 'root': str(self.project), 'journals': [str(journal) for journal in journals]}
        directory = changes._open_directory(self.records)
        try:
            io = changes.os
            fd = io.open('session.json', io.O_WRONLY | io.O_CREAT | io.O_EXCL | io.O_NOFOLLOW, 0o600, dir_fd=directory)
            with io.fdopen(fd, 'w', encoding='utf-8') as output:
                json.dump(value, output)
        finally:
            changes.os.close(directory)
        return self.records / 'session.json'

    def grant_shared_read(self, path):
        icacls = Path(os.environ['SystemRoot']) / 'System32' / 'icacls.exe'
        result = subprocess.run([str(icacls), str(path), '/grant', '*S-1-1-0:(R)'],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))

    def test_snapshot_replace_move_and_session_recovery(self):
        record = changes.apply(self.project, self.plan(self.replace, self.snapshot, self.move),
                               self.config, self.records)
        self.assertEqual(self.readme.read_bytes(), self.updated)
        self.assertEqual((self.project / self.snapshot['destination']).read_bytes(), self.original)
        self.assertEqual((self.project / self.move['destination']).read_bytes(), b'archive me')
        self.assertFalse((self.project / 'old.md').exists())
        self.assertEqual(changes.verify(self.project, record, self.config)['status'], 'Passed')
        self.assertNotIn('\\', record['created_files'][0]['temp'])
        manifest = self.manifest(record['journal_path'])
        recovery = sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual(recovery['status'], 'Passed')
        recovered = changes.recover(self.project, Path(record['journal_path']), self.config)
        self.assertEqual(changes.verify(self.project, recovered, self.config)['status'], 'Passed')
        self.assertEqual(self.readme.read_bytes(), self.original)
        self.assertEqual((self.project / 'old.md').read_bytes(), b'archive me')
        self.assertFalse((self.project / 'history').exists())

    def test_recovers_after_replace_before_receipt(self):
        atomic = changes._atomic

        def interrupt(*args):
            atomic(*args)
            raise KeyboardInterrupt()

        with patch.object(changes, '_atomic', interrupt), self.assertRaises(KeyboardInterrupt):
            changes.apply(self.project, self.plan(self.replace, self.snapshot), self.config, self.records)
        self.assertEqual(self.readme.read_bytes(), self.updated)
        journal, = self.records.glob('*.json')
        self.assertEqual(json.loads(journal.read_text(encoding='utf-8'))['status'], 'failed')
        recovered = changes.recover(self.project, journal, self.config)
        self.assertEqual(changes.verify(self.project, recovered, self.config)['status'], 'Passed')
        self.assertEqual(self.readme.read_bytes(), self.original)
        self.assertFalse((self.project / 'history').exists())

    def test_project_lock_refuses_another_process(self):
        source_path = str(Path(changes.__file__).resolve().parents[1])
        code = '''
import sys
from fifan_maintenance import changes
try:
    with changes._project_lock(sys.argv[1]):
        raise RuntimeError('acquired a project lock already held by another process')
except ValueError as error:
    if 'project busy' not in str(error):
        raise
'''
        with changes._project_lock(self.project):
            result = subprocess.run([sys.executable, '-B', '-c', code, str(self.project)],
                                    env={**os.environ, 'PYTHONPATH': source_path},
                                    capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        self.assertEqual(changes.verify(self.project, record, self.config)['status'], 'Passed')

    @unittest.skipUnless(sys.platform == 'win32', 'native NTFS streams')
    def test_refuses_to_replace_a_file_with_an_alternate_stream(self):
        stream = Path(str(self.readme) + ':fixture')
        stream.write_bytes(b'keep the stream')
        with self.assertRaisesRegex(ValueError, 'alternate data streams'):
            changes.apply(self.project, self.plan(self.replace), self.config, self.records)
        self.assertEqual(self.readme.read_bytes(), self.original)
        self.assertEqual(stream.read_bytes(), b'keep the stream')
        self.assertFalse(list(self.project.glob('.fifan-*')))

    @unittest.skipUnless(sys.platform == 'win32', 'Windows path spellings')
    def test_rejects_ambiguous_or_special_destination_names(self):
        for name in ('README.md:stream', 'name.', 'name ', 'NUL.md', 'LPT1.md', 'C:other'):
            with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                self.plan({**self.move, 'destination': name})
        self.assertEqual((self.project / 'old.md').read_bytes(), b'archive me')
        self.assertFalse(self.records.exists())

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows ACLs')
    def test_snapshot_is_private_in_a_shared_directory(self):
        archive = self.project / 'history' / 'keep'
        archive.mkdir(parents=True)
        self.grant_shared_read(archive)
        original_link = changes.os.link
        attempted = []
        def race(src, dst, **kwargs):
            with self.assertRaises(PermissionError):
                (archive / src).rename(archive / 'substituted')
            attempted.append(True)
            return original_link(src, dst, **kwargs)
        with patch.object(changes.os, 'link', race):
            record = changes.apply(self.project, self.plan(self.snapshot), self.config, self.records)
        self.assertEqual(attempted, [True])
        snap = self.project / self.snapshot['destination']
        self.assertEqual(snap.read_bytes(), self.original)
        io = changes.os
        directory = changes._open_directory(archive)
        try:
            with self.assertRaisesRegex(ValueError, 'Windows (object|private DACL)'):
                io.require_private(directory, directory=True)
            fd = io.open(snap.name, io.O_RDONLY | io.O_NOFOLLOW, dir_fd=directory)
            try:
                io.require_private(fd, directory=False)
            finally:
                io.close(fd)
        finally:
            io.close(directory)
        changes.recover(self.project, Path(record['journal_path']), self.config)
        self.assertFalse(snap.exists())

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows ACLs')
    def test_refuses_existing_shared_records_directory(self):
        self.records.mkdir()
        self.grant_shared_read(self.records)
        with self.assertRaisesRegex(ValueError, 'Windows (object|private DACL)'):
            changes.apply(self.project, self.plan(self.replace), self.config, self.records)
        self.assertEqual(self.readme.read_bytes(), self.original)
        self.assertFalse(list(self.records.iterdir()))

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows ACLs')
    def test_refuses_a_journal_with_shared_access(self):
        record = changes.apply(self.project, self.plan(self.replace), self.config, self.records)
        journal = Path(record['journal_path'])
        manifest = self.manifest(journal)
        self.grant_shared_read(journal)
        with self.assertRaisesRegex(ValueError, 'private DACL'):
            changes.recover(self.project, journal, self.config)
        with self.assertRaisesRegex(ValueError, 'private DACL'):
            sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual(self.readme.read_bytes(), self.updated)

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows read-only file behavior')
    def test_read_only_replace_move_and_snapshot_abort_the_entire_batch(self):
        old = self.project / 'old.md'
        old.chmod(stat.S_IREAD)
        self.addCleanup(old.chmod, stat.S_IWRITE)
        readonly_snapshot = {**self.snapshot, 'path': old.name, 'destination': 'history/readonly.md',
                             'expected_sha256': changes._hash(old.read_bytes())}
        readonly_replace = {'type': 'replace', 'path': old.name, 'old': 'archive me', 'new': 'edited'}
        for operation in (self.move, readonly_snapshot, readonly_replace):
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, 'require a writable source'):
                changes.apply(self.project, self.plan(self.snapshot, self.replace, operation), self.config, self.records)
            self.assertEqual(self.readme.read_bytes(), self.original)
            self.assertFalse((self.project / 'history').exists())
            self.assertFalse(self.records.exists())
            self.assertFalse(list(self.project.glob('.fifan-*')))

    @unittest.skipUnless(sys.platform == 'win32', 'native NTFS streams')
    def test_recovery_preserves_later_snapshot_stream(self):
        record = changes.apply(self.project, self.plan(self.snapshot, self.replace), self.config, self.records)
        journal = Path(record['journal_path'])
        manifest = self.manifest(journal)
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        snap = self.project / self.snapshot['destination']
        stream = Path(str(snap) + ':fixture')
        stream.write_bytes(b'new independent work')
        original_record = journal.read_bytes()
        self.assertEqual(changes.verify(self.project, record, self.config)['status'], 'Failed')
        for action in (lambda: changes.recover(self.project, journal, self.config),
                       lambda: sessions.recovery_preview(self.project, self.config, manifest),
                       lambda: sessions.recover(self.project, self.config, manifest, approved)):
            with self.assertRaisesRegex(ValueError, 'alternate data streams'):
                action()
            self.assertEqual(snap.read_bytes(), self.original)
            self.assertEqual(stream.read_bytes(), b'new independent work')
            self.assertEqual(self.readme.read_bytes(), self.updated)
            self.assertEqual(journal.read_bytes(), original_record)

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows ACLs')
    def test_replace_checks_permissions_before_candidate_contains_data(self):
        self.readme.unlink()
        io = changes.os
        directory = changes._open_directory(self.project)
        try:
            fd = io.open(self.readme.name, io.O_WRONLY | io.O_CREAT | io.O_EXCL | io.O_NOFOLLOW, 0o600, dir_fd=directory)
            with io.fdopen(fd, 'wb') as output:
                output.write(self.original)
        finally:
            io.close(directory)
        check_metadata = changes.copy_xattrs

        def check_empty_candidate(source, candidate, limit):
            self.assertEqual(io.fstat(candidate).st_size, 0)
            return check_metadata(source, candidate, limit)

        with patch.object(changes, 'copy_xattrs', check_empty_candidate):
            with self.assertRaisesRegex(ValueError, 'preserve Windows permissions'):
                changes.apply(self.project, self.plan(self.replace), self.config, self.records)
        self.assertEqual(self.readme.read_bytes(), self.original)
        self.assertFalse(list(self.project.glob('.fifan-*')))

    @unittest.skipUnless(sys.platform == 'win32', 'Windows path spellings')
    def test_parent_directory_aliases_are_rejected_before_publication(self):
        for first, second in (('History/a.md', 'history/b.md'), ('History/Sub/a.md', 'History/sub/b.md')):
            with self.subTest(first=first, second=second), self.assertRaisesRegex(ValueError, 'one parent directory'):
                self.plan({**self.snapshot, 'destination': first}, {**self.move, 'destination': second})
        self.assertFalse(self.records.exists())
        self.assertFalse((self.project / 'History').exists())

    def test_move_recovery_refuses_a_replacement_inode(self):
        record = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        journal = Path(record['journal_path'])
        self.assertEqual(changes.load_journal(self.project, journal, self.config), record)
        duplicate = journal.with_name('duplicate.json')
        duplicate.write_bytes(journal.read_bytes())
        with self.assertRaises(ValueError):
            changes.load_journal(self.project, duplicate, self.config)
        dest = self.project / self.move['destination']
        old = dest.with_name('kept.md')
        dest.rename(old)
        dest.write_bytes(old.read_bytes())
        dest.chmod(stat.S_IMODE(old.stat().st_mode))
        self.assertNotEqual(dest.stat().st_ino, old.stat().st_ino)
        before = journal.read_bytes()
        manifest = self.manifest(journal)
        self.assertEqual(changes.verify(self.project, record, self.config)['status'], 'Failed')
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            changes.recover(self.project, journal, self.config)
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual(dest.read_bytes(), b'archive me')
        self.assertEqual(old.read_bytes(), b'archive me')
        self.assertEqual(journal.read_bytes(), before)
        self.assertFalse((self.project / 'old.md').exists())

    def test_legacy_move_requires_proven_ownership_before_undo(self):
        record = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        journal = Path(record['journal_path'])
        del record['move_owners']
        changes._save(journal, record)
        manifest = self.manifest(journal)
        self.assertEqual(changes.verify(self.project, record, self.config)['status'], 'Failed')
        with self.assertRaisesRegex(ValueError, 'no recorded ownership'):
            changes.recover(self.project, journal, self.config)
        with self.assertRaisesRegex(ValueError, 'no recorded ownership'):
            sessions.recovery_preview(self.project, self.config, manifest)
        self.assertTrue((self.project / self.move['destination']).is_file())
        self.assertFalse((self.project / 'old.md').exists())

    def test_history_observes_a_bound_move(self):
        changes.apply(self.project, self.plan(self.move), self.config, self.records)
        history = sessions.history(self.project, self.config, [self.records])
        journal, = history['records']
        self.assertEqual(journal['verification'], 'Passed')
        file, = journal['files']
        self.assertEqual(file['operation_current_state'], 'matches_after')

    def test_recovered_move_chain_checks_only_final_sources(self):
        first = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        onward = {**self.move, 'path': self.move['destination'], 'destination': 'relocated/old.md'}
        second = changes.apply(self.project, self.plan(onward), self.config, self.records)
        manifest = self.manifest(first['journal_path'], second['journal_path'])
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        sessions.recover(self.project, self.config, manifest, approved)
        self.assertEqual(sessions.verify(self.project, self.config, manifest)['status'], 'Passed')
        source = self.project / 'old.md'
        retained = source.with_name('retained.md')
        source.rename(retained)
        source.write_bytes(retained.read_bytes())
        source.chmod(stat.S_IMODE(retained.stat().st_mode))
        self.assertNotEqual(source.stat().st_ino, retained.stat().st_ino)
        for action in (sessions.verify, sessions.recovery_preview):
            with self.assertRaisesRegex(ValueError, 'recovered session move ownership changed'):
                action(self.project, self.config, manifest)

    def test_recovered_move_source_may_be_rewritten_by_an_earlier_undo(self):
        first = changes.apply(self.project, self.plan(self.replace), self.config, self.records)
        move = {**self.move, 'path': self.readme.name}
        second = changes.apply(self.project, self.plan(move), self.config, self.records)
        manifest = self.manifest(first['journal_path'], second['journal_path'])
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        sessions.recover(self.project, self.config, manifest, approved)
        self.assertEqual(self.readme.read_bytes(), self.original)
        self.assertEqual(sessions.verify(self.project, self.config, manifest)['status'], 'Passed')

    def test_recovered_move_accepts_earlier_undo_with_durable_progress(self):
        first = changes.apply(self.project, self.plan(self.replace), self.config, self.records)
        second = changes.apply(self.project, self.plan({**self.move, 'path': self.readme.name}),
                               self.config, self.records)
        manifest = self.manifest(first['journal_path'], second['journal_path'])
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        save = changes._save

        def interrupt(path, current):
            save(path, current)
            if str(path) == first['journal_path'] and current['status'] == 'recovering' and current['restored'] == [0]:
                raise KeyboardInterrupt()

        with patch.object(changes, '_save', interrupt), self.assertRaises(KeyboardInterrupt):
            sessions.recover(self.project, self.config, manifest, approved)
        resumed = sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual(sessions.recover(self.project, self.config, manifest, resumed)['completion'], 'all_recovered')
        self.assertEqual(self.readme.read_bytes(), self.original)

    def test_move_chain_resumes_after_undo_before_receipt_and_checks_inode(self):
        first = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        onward = {**self.move, 'path': self.move['destination'], 'destination': 'relocated/old.md'}
        second = changes.apply(self.project, self.plan(onward), self.config, self.records)
        manifest = self.manifest(first['journal_path'], second['journal_path'])
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        save = changes._save

        def interrupt_before_save(path, current):
            if str(path) == first['journal_path'] and current['status'] == 'recovering' and current['restored'] == [0]:
                raise KeyboardInterrupt()
            save(path, current)

        with patch.object(changes, '_save', interrupt_before_save), self.assertRaises(KeyboardInterrupt):
            sessions.recover(self.project, self.config, manifest, approved)
        self.assertEqual(changes.load_journal(self.project, first['journal_path'], self.config)['restored'], [])
        self.assertEqual(changes.load_journal(self.project, second['journal_path'], self.config)['status'], 'recovered')
        self.assertFalse((self.project / self.move['destination']).exists())
        resumed = sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual(resumed['steps'][1]['operations'][0]['observed'], 'before')

        source = self.project / self.move['path']
        retained = source.with_name('retained.md')
        source.rename(retained)
        source.write_bytes(retained.read_bytes())
        source.chmod(stat.S_IMODE(retained.stat().st_mode))
        self.assertNotEqual(source.stat().st_ino, retained.stat().st_ino)
        before = Path(first['journal_path']).read_bytes()
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            sessions.recover(self.project, self.config, manifest, resumed)
        self.assertEqual(Path(first['journal_path']).read_bytes(), before)
        self.assertEqual(source.read_bytes(), b'archive me')
        os.replace(retained, source)

        self.assertEqual(sessions.recover(self.project, self.config, manifest, resumed)['completion'], 'all_recovered')
        self.assertEqual(sessions.verify(self.project, self.config, manifest)['status'], 'Passed')

    def test_move_chain_resumes_between_link_and_unlink(self):
        first = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        onward = {**self.move, 'path': self.move['destination'], 'destination': 'relocated/old.md'}
        second = changes.apply(self.project, self.plan(onward), self.config, self.records)
        manifest = self.manifest(first['journal_path'], second['journal_path'])
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        move = changes._move

        def interrupt_after_link(root, source, dest, expected, config):
            if dest == self.move['path']:
                os.link(root / source, root / dest)
                raise KeyboardInterrupt()
            move(root, source, dest, expected, config)

        with patch.object(changes, '_move', interrupt_after_link), self.assertRaises(KeyboardInterrupt):
            sessions.recover(self.project, self.config, manifest, approved)
        self.assertTrue(os.path.samefile(self.project / self.move['path'], self.project / self.move['destination']))
        resumed = sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual(resumed['steps'][1]['operations'][0]['observed'], 'linked')
        self.assertEqual(sessions.recover(self.project, self.config, manifest, resumed)['completion'], 'all_recovered')
        self.assertEqual(sessions.verify(self.project, self.config, manifest)['status'], 'Passed')

    def test_replacing_a_move_target_does_not_fabricate_the_original_identity(self):
        first = changes.apply(self.project, self.plan(self.move), self.config, self.records)
        replace = {'type': 'replace', 'path': self.move['destination'], 'old': 'archive me', 'new': 'changed'}
        second = changes.apply(self.project, self.plan(replace), self.config, self.records)
        manifest = self.manifest(first['journal_path'], second['journal_path'])
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            sessions.recovery_preview(self.project, self.config, manifest)
        self.assertEqual((self.project / self.move['destination']).read_bytes(), b'changed')
        self.assertFalse((self.project / 'old.md').exists())

    @unittest.skipUnless(sys.platform == 'win32', 'native NTFS directory streams')
    def test_recovery_preserves_later_directory_stream(self):
        record = changes.apply(self.project, self.plan(self.snapshot, self.move), self.config, self.records)
        journal = Path(record['journal_path'])
        manifest = self.manifest(journal)
        approved = sessions.recovery_preview(self.project, self.config, manifest)
        original_record = journal.read_bytes()
        for operation in (self.snapshot, self.move):
            with self.subTest(operation=operation):
                path = self.project / operation['destination']
                stream = Path(str(path.parent) + ':fixture')
                stream.write_bytes(b'directory data')
                try:
                    for action in (lambda: changes.recover(self.project, journal, self.config),
                                   lambda: sessions.recovery_preview(self.project, self.config, manifest),
                                   lambda: sessions.recover(self.project, self.config, manifest, approved)):
                        with self.assertRaisesRegex(ValueError, 'alternate data streams'):
                            action()
                        self.assertTrue(path.is_file())
                        self.assertEqual(stream.read_bytes(), b'directory data')
                        self.assertEqual(journal.read_bytes(), original_record)
                finally:
                    stream.unlink()
        changes.recover(self.project, journal, self.config)
        self.assertFalse((self.project / 'history').exists())

    @unittest.skipUnless(sys.platform == 'win32', 'native NTFS directory streams')
    def test_directory_stream_added_after_preflight_blocks_deletion(self):
        record = changes.apply(self.project, self.plan(self.snapshot), self.config, self.records)
        journal = Path(record['journal_path'])
        snap = self.project / self.snapshot['destination']
        stream = Path(str(snap.parent) + ':fixture')
        save = changes._save

        def add_stream_after_restore(path, current):
            save(path, current)
            if current['status'] == 'recovering' and current['restored'] == [0]:
                stream.write_bytes(b'late directory data')

        with patch.object(changes, '_save', add_stream_after_restore):
            with self.assertRaisesRegex(ValueError, 'alternate data streams'):
                changes.recover(self.project, journal, self.config)
        self.assertEqual(stream.read_bytes(), b'late directory data')
        self.assertFalse(snap.exists())
        self.assertEqual(changes.load_journal(self.project, journal, self.config)['status'], 'recovering')
        stream.unlink()
        self.assertEqual(changes.recover(self.project, journal, self.config)['status'], 'recovered')
