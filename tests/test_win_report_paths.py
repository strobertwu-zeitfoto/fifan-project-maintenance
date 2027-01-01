"""Cross-platform coverage for guarded report destinations and journal reads."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from fifan_maintenance import changes
from fifan_maintenance.cli import main
from fifan_maintenance.project import load_config


class ReportPaths(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.root = self.base / 'Project'
        self.root.mkdir()
        self.source = self.root / 'A.md'
        self.source.write_bytes(b'[a](missing?api-key=FAKE_A) [b](missing?api_key=FAKE_B)')
        (self.root / 'B.md').write_bytes(b'B')
        self.profile = self.base / 'profile.json'
        self.original = json.dumps(dict(schema_version=1, sources=['A.md', 'B.md'])).encode()
        self.profile.write_bytes(self.original)

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*map(str, args), '--project', str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_report_collisions_rejected_before_first_write(self):
        report = self.base / 'out.json'
        for args in [('check', '--task-profile', self.profile, '--preflight', '--output', self.profile),
                     ('profile', 'derive', '--from', self.profile, '--sources', 'A.md', '--output', self.profile),
                     ('check', '--files', 'A.md', '--output', report, '--state', report),
                     ('check', '--task-profile', self.profile, '--output', report, '--state', self.profile),
                     ('compare', '--before', self.profile, '--after', self.profile, '--output', self.profile),
                     ('report', '--input', self.profile, '--output', self.profile)]:
            with self.subTest(args=args):
                code, _, err = self.invoke(*args)
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(err)['reason_code'], 'OUTPUT_INPUT_CONFLICT')
                self.assertEqual(self.profile.read_bytes(), self.original)
                self.assertFalse(report.exists())

    def test_missing_outputs_with_double_root_never_publish(self):
        if self.root.anchor != '/':
            self.skipTest('POSIX root')
        report = self.base / 'missing.json'
        for first, second in [(report, '/' + str(report)), ('/' + str(report), report)]:
            code, _, _ = self.invoke('check', '--files', 'A.md', '--output', first, '--state', second)
            self.assertEqual(code, 2)
            self.assertFalse(report.exists())

    def test_alias_never_creates_or_replaces_inside_project(self):
        alias = self.base / 'project'
        if not alias.exists() or not self.root.samefile(alias):
            self.skipTest('case-sensitive volume')
        before = self.source.read_bytes()
        for target in (alias / 'A.md', alias / 'extra' / 'out.json'):
            self.assertEqual(self.invoke('check', '--files', 'A.md', '--preflight', '--output', target)[0], 2)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertFalse((self.root / 'extra').exists())
        with self.assertRaises((OSError, ValueError)):
            changes._output(alias / 'records', self.root)
        self.assertFalse((self.root / 'records').exists())

    def test_json_redaction_and_distinct_state(self):
        report, state = self.base / 'report.json', self.base / 'state.json'
        code, _, err = self.invoke('check', '--files', 'A.md', '--checks', 'links',
                                   '--format', 'json', '--output', report, '--state', state)
        self.assertEqual(code, 1, err)
        for f in (report, state):
            data = f.read_bytes()
            self.assertNotIn(b'FAKE_', data)
            self.assertIn(b'[REDACTED]', data)
            self.assertEqual(len(json.loads(data)['findings']), 2)

    def test_verify_requires_original_journal(self):
        cfg = load_config(self.root)
        plan = changes.preview(self.root, {'operations': [
            dict(type='replace', path='B.md', old='B', new='C')]}, cfg)
        record = changes.apply(self.root, plan, cfg, self.base / 'records')
        journal = Path(record['journal_path'])
        copy = self.base / journal.name
        copy.write_bytes(journal.read_bytes())
        self.assertEqual(self.invoke('verify', '--journal', journal)[0], 0)
        self.assertEqual(self.invoke('verify', '--journal', copy)[0], 2)
