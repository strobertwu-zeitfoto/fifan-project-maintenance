"""Subprocess transport with limits while reading, not after communicate allocates."""
from __future__ import annotations

import subprocess
import threading
import os
import signal
import shutil
from pathlib import Path


def trusted_executable(name, root):
    """PATH selects installed tools, never material owned by the inspected tree."""
    if os.name == "nt":
        # Windows can search the current directory even when a PATH is supplied.
        # Only select native executables from explicit absolute PATH entries.
        filename = name if name.lower().endswith(".exe") else name + ".exe"
        candidate = next((directory / filename for entry in os.get_exec_path()
                          if (directory := Path(entry.strip('"'))).is_absolute()
                          and (directory / filename).is_file()), None)
    else:
        candidate = shutil.which(name)
    if candidate is None:
        raise OSError('trusted executable unavailable: ' + name)
    executable = Path(candidate).resolve(strict=True)
    if executable.is_relative_to(Path(root).resolve(strict=True)):
        raise OSError('project-owned executable rejected: ' + name)
    return str(executable)


def run_bounded(command, *, input, timeout, env=None, cwd=None, output_limit=8 * 1024 * 1024):
    windows = os.name == "nt"
    if windows:
        from .win_process import WinProcess
        process = WinProcess(command, env=env, cwd=cwd)
    else:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env, cwd=cwd, start_new_session=True)
    outputs = {"stdout": [], "stderr": []}
    overflow = threading.Event()
    read_errors = []

    def stop():
        if windows:
            process.stop()
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def read(stream, key, limit):
        size = 0
        try:
            while True:
                block = stream.read1(min(65536, max(1, limit - size + 1)))
                if not block:
                    break
                size += len(block)
                if size > limit:
                    overflow.set()
                    stop()
                    break
                outputs[key].append(block)
        except OSError as error:
            read_errors.append(error)
            stop()
        finally:
            stream.close()

    def write():
        try:
            process.stdin.write(input)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                process.stdin.close()
            except (BrokenPipeError, OSError):
                pass

    streams = [
        (process.stdin, threading.Thread(target=write, daemon=True)),
        (process.stdout, threading.Thread(target=read, args=(process.stdout, "stdout", output_limit), daemon=True)),
        (process.stderr, threading.Thread(target=read, args=(process.stderr, "stderr", 65536), daemon=True)),
    ]
    started = []
    timed_out = None
    try:
        for stream, thread in streams:
            thread.start()
            started.append(thread)
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        stop()
        process.wait()
        timed_out = error
    except BaseException:
        stop()
        process.wait()
        raise
    finally:
        try:
            # Descendants may still hold the pipes after their immediate parent exits.
            if windows:
                process.stop()
            for stream, thread in streams:
                if thread in started:
                    thread.join(timeout=1)
                else:
                    stream.close()
        finally:
            if windows:
                process.close()
    if timed_out is not None:
        timed_out.output = b"".join(outputs["stdout"])
        raise timed_out
    if overflow.is_set():
        raise ValueError("subprocess output budget exhausted")
    if read_errors:
        raise read_errors[0]
    if windows and any(thread.is_alive() for thread in started):
        raise OSError("subprocess pipes did not drain after job exit")
    return subprocess.CompletedProcess(command, process.returncode, b"".join(outputs["stdout"]), b"".join(outputs["stderr"]))
