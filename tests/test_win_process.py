"""Native Windows tests using only Python children and temporary files."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from fifan_maintenance.process import run_bounded, trusted_executable


@unittest.skipUnless(os.name == "nt", "Windows Job Object tests")
class WinProcessTests(unittest.TestCase):
    def test_binary_pipes_unicode_arguments_and_exit_code(self):
        with tempfile.TemporaryDirectory(prefix="维护 工具 ") as cwd:
            env = {**os.environ, "FIFAN_PROCESS_TEST": "测试"}
            code = (
                "import os, sys; "
                "assert sys.argv[1] == '\u6709 \u7a7a\u683c'; "
                "assert os.environ['FIFAN_PROCESS_TEST'] == '\u6d4b\u8bd5'; "
                "assert os.path.samefile(os.getcwd(), sys.argv[2]); "
                "sys.stdout.buffer.write(sys.stdin.buffer.read()); "
                "sys.stderr.buffer.write(b'error'); sys.exit(7)"
            )
            result = run_bounded([sys.executable, "-c", code, "有 空格", cwd],
                                 input=b"a\x00\xff\r\nb" * 100000, timeout=15, cwd=cwd, env=env)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, b"a\x00\xff\r\nb" * 100000)
        self.assertEqual(result.stderr, b"error")

    def test_both_output_budgets_stop_a_running_child(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream), self.assertRaisesRegex(ValueError, "output budget exhausted"):
                code = f"import sys, time; sys.{stream}.buffer.write(b'x' * 2000000); time.sleep(60)"
                run_bounded([sys.executable, "-c", code], input=b"", timeout=10, output_limit=1024)

    def _descendant_command(self, wait):
        child = "import time; time.sleep(60)"
        code = (
            "import subprocess, sys, time; "
            f"child = subprocess.Popen([sys.executable, '-c', {child!r}]); "
            "print(child.pid, flush=True); "
            f"time.sleep({wait})"
        )
        return [sys.executable, "-c", code]

    def _assert_process_exited(self, output):
        import _winapi

        pid = int(output.strip())
        try:
            handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        except OSError as error:
            if error.winerror == 87:  # ERROR_INVALID_PARAMETER: process no longer exists.
                return
            raise
        try:
            self.assertEqual(_winapi.WaitForSingleObject(handle, 2000), _winapi.WAIT_OBJECT_0)
        finally:
            _winapi.CloseHandle(handle)

    def test_timeout_preserves_output_and_kills_descendant(self):
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            run_bounded(self._descendant_command(wait=60), input=b"", timeout=4)
        self._assert_process_exited(caught.exception.stdout)

    def test_normal_exit_kills_descendant_holding_inherited_pipes(self):
        result = run_bounded(self._descendant_command(wait=0), input=b"", timeout=10)
        self.assertEqual(result.returncode, 0)
        self._assert_process_exited(result.stdout)

    def test_worker_inside_a_job_can_start_its_own_bounded_process(self):
        import fifan_maintenance.process as transport

        module_root = str(Path(transport.__file__).resolve().parents[1])
        env = {**os.environ, "PYTHONPATH": module_root}
        code = (
            "import sys; from fifan_maintenance.process import run_bounded; "
            "result = run_bounded([sys.executable, '-c', 'print(42)'], input=b'', timeout=5); "
            "assert result.returncode == 0; sys.stdout.buffer.write(result.stdout)"
        )
        result = run_bounded([sys.executable, "-c", code], input=b"", timeout=10, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b"42")

    def test_assignment_failure_never_runs_child_code(self):
        import ctypes
        from fifan_maintenance.win_process import _kernel

        def denied(*_args):
            ctypes.set_last_error(5)  # ERROR_ACCESS_DENIED
            return False

        with tempfile.TemporaryDirectory() as cwd:
            marker = Path(cwd) / "executed"
            code = "from pathlib import Path; import sys; Path(sys.argv[1]).touch()"
            with patch.object(_kernel, "AssignProcessToJobObject", denied), self.assertRaises(OSError) as caught:
                run_bounded([sys.executable, "-c", code, str(marker)], input=b"", timeout=10)
            self.assertEqual(caught.exception.winerror, 5)
            self.assertFalse(marker.exists())

    def test_executable_search_requires_explicit_path_and_rejects_project_owned_file(self):
        with tempfile.TemporaryDirectory() as cwd:
            root = Path(cwd) / "project"
            root.mkdir()
            candidate = root / "fifan-test-command.exe"
            candidate.touch()
            previous = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, {"PATH": "."}), self.assertRaisesRegex(OSError, "unavailable"):
                    trusted_executable(candidate.stem, root)
            finally:
                os.chdir(previous)
            with patch.dict(os.environ, {"PATH": str(root)}), self.assertRaisesRegex(OSError, "project-owned"):
                trusted_executable(candidate.stem, root)


if __name__ == "__main__":
    unittest.main()
