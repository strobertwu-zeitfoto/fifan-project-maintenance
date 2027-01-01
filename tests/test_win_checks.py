"""Real native CLI and handle-boundary checks on an isolated Windows project."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from fifan_maintenance import project


@unittest.skipUnless(os.name == 'nt', 'Windows native integration')
class WindowsChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / '测试 项目'
        self.root.mkdir()
        self.readme = self.root / 'README.md'
        self.readme.write_bytes(b'[target](guide.md#section)\r\n')
        (self.root / 'settings.json').write_bytes(b'{')
        self.outside = base / 'outside'
        self.outside.mkdir()

    def check(self, *opts, expected=0):
        cmd = [sys.executable, '-B', '-m', 'fifan_maintenance.cli', 'check',
               '--project', str(self.root), '--checks', 'documents,links,configs', *opts]
        p = subprocess.run(cmd, capture_output=True, timeout=45)
        self.assertEqual(p.returncode, expected, (p.stdout[:500], p.stderr[-500:]))
        if expected < 2:
            return json.loads(p.stdout)

    def test_read_scope_and_unknown(self):
        args = ['--files', 'README.md', 'settings.json']
        self.assertEqual(self.check(*args, '--preflight')['status'], 'Preview')
        report = self.check(*args, '--format', 'json', expected=1)
        self.assertEqual({f['code'] for f in report['findings']}, {'invalid_format', 'missing-target'})
        (self.root / 'guide.md').write_bytes(b'# Section')
        (self.root / 'settings.json').write_bytes(b'{}')
        report = self.check(*args, '--format', 'json')
        self.assertEqual([(f['code'], f['status']) for f in report['findings']],
                         [('anchor-body-not-authorized', 'Unknown')])
        self.assertEqual(report['file_count'], 2)
        self.assertEqual(self.readme.read_bytes(), b'[target](guide.md#section)\r\n')

    def test_disk_walk_and_outside_output(self):
        (self.root / 'settings.json').write_bytes(b'{}')
        (self.root / 'guide.md').write_bytes(b'# Section')
        dest = self.outside / 'records' / 'report.json'
        p = subprocess.run([sys.executable, '-B', '-m', 'fifan_maintenance.cli', 'check',
                            '--project', str(self.root), '--format', 'json', '--output', str(dest)],
                           capture_output=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        report = json.loads(dest.read_bytes())
        self.assertTrue(report['file_coverage']['complete'])
        self.assertFalse([f for f in report['findings'] if f['code']=='worker_incomplete'])
        self.assertEqual(report['file_count'], 3)

    def test_alias_ads_and_junction(self):
        for rel in ['README.md:secret', 'readme.md', 'C:README.md', 'README.md.', 'AUX.txt', '../README.md']:
            with self.subTest(rel=rel), self.assertRaises((OSError, ValueError)):
                project.read_bytes(self.root, rel, 100)
        link = self.root / 'nested'
        (self.outside / 'secret.txt').write_bytes(b'outside')
        subprocess.run([str(Path(os.environ['SystemRoot'])/'System32/cmd.exe'), '/d','/c',
                        'mklink','/J',str(link),str(self.outside)], check=True, capture_output=True)
        try:
            with self.assertRaises((OSError, ValueError)):
                project.read_bytes(self.root, 'nested/secret.txt', 100)
            with self.assertRaises((OSError, ValueError)):
                project.project_root(link)
            self.check('--files','README.md','--output',str(link / 'report.json'),expected=2)
            self.assertFalse((self.outside / 'report.json').exists())
            report = self.check('--format', 'json', expected=1)
            self.assertFalse(report['file_coverage']['enumeration_complete'])
            self.assertIn(('settings.json', 'invalid_format'),
                          {(f['path'], f['code']) for f in report['findings']})
            self.assertEqual(report['file_count'], 2)
        finally:
            link.rmdir()

    def test_preview_refuses_unwritable_or_overlong_output_before_writing(self):
        import hashlib
        request = self.outside / 'request.json'
        request.write_text(json.dumps({'version': 3, 'operations': [
            {'type': 'replace_many', 'path': 'README.md',
             'expected_sha256': hashlib.sha256(self.readme.read_bytes()).hexdigest(),
             'patches': [{'old': 'target', 'new': 'new'}]}]}), encoding='utf-8')
        diff = self.outside / 'diff'
        diff.write_bytes(b'old')
        diff.chmod(0o444)
        self.addCleanup(diff.chmod, 0o666)
        for name, extra in [('plan', ['--diff-output', str(diff)]), ('x' * 230, [])]:
            plan = self.outside / name
            cmd = [sys.executable, '-B', '-m', 'fifan_maintenance.cli', 'preview',
                   '--project', str(self.root), '--request', str(request), '--plan', str(plan)]
            p = subprocess.run(cmd + extra, capture_output=True, timeout=30)
            self.assertEqual(p.returncode, 2, p.stdout[:300])
            self.assertFalse(plan.exists())
        self.assertEqual(diff.read_bytes(), b'old')
        plan = self.outside / 'normal'
        p = subprocess.run(cmd[:-1] + [str(plan)], capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr[-400:])
        self.assertTrue(Path(json.loads(p.stdout)['receipt']).exists())
