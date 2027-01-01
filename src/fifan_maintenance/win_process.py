"""Windows subprocesses assigned to a kill-on-close job before resuming."""
from __future__ import annotations

import _winapi
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import math
import msvcrt
import os
from pathlib import Path
import subprocess
import threading


class _BasicJobLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class _ExtendedJobLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicJobLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
_kernel.CreateJobObjectW.restype = wintypes.HANDLE
_kernel.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
_kernel.SetInformationJobObject.restype = wintypes.BOOL
_kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
_kernel.AssignProcessToJobObject.restype = wintypes.BOOL
_kernel.ResumeThread.argtypes = (wintypes.HANDLE,)
_kernel.ResumeThread.restype = wintypes.DWORD

_JOB_EXTENDED_LIMIT_INFORMATION = 9
_JOB_KILL_ON_CLOSE = 0x2000
_CREATE_SUSPENDED = 0x00000004
_THREAD_ERROR = 0xFFFFFFFF


def _pipe(child_ends, parent_streams, *, to_child):
    read, write = os.pipe()
    child, parent = (read, write) if to_child else (write, read)
    child_ends.callback(os.close, child)
    try:
        stream = os.fdopen(parent, "wb" if to_child else "rb")
    except BaseException:
        os.close(parent)
        raise
    parent_streams.callback(stream.close)
    os.set_inheritable(child, True)
    return msvcrt.get_osfhandle(child), stream


class WinProcess:
    """Own the job and process handles. The caller owns the three pipe streams."""

    def __init__(self, command, *, env=None, cwd=None):
        executable = Path(command[0])
        if not executable.is_absolute() or executable.suffix.lower() != ".exe":
            raise OSError("an absolute Windows .exe is required")
        self.args = command
        self.returncode = None
        self._job_lock = threading.Lock()
        with ExitStack() as native, ExitStack() as child_ends, ExitStack() as parent_streams:
            job = _kernel.CreateJobObjectW(None, None)
            if not job:
                raise ctypes.WinError(ctypes.get_last_error())
            native.callback(_winapi.CloseHandle, job)
            limits = _ExtendedJobLimits()
            limits.BasicLimitInformation.LimitFlags = _JOB_KILL_ON_CLOSE
            if not _kernel.SetInformationJobObject(job, _JOB_EXTENDED_LIMIT_INFORMATION,
                                                  ctypes.byref(limits), ctypes.sizeof(limits)):
                raise ctypes.WinError(ctypes.get_last_error())

            stdin, self.stdin = _pipe(child_ends, parent_streams, to_child=True)
            stdout, self.stdout = _pipe(child_ends, parent_streams, to_child=False)
            stderr, self.stderr = _pipe(child_ends, parent_streams, to_child=False)
            startup = subprocess.STARTUPINFO(
                dwFlags=subprocess.STARTF_USESTDHANDLES,
                hStdInput=stdin, hStdOutput=stdout, hStdError=stderr,
                lpAttributeList={"handle_list": [stdin, stdout, stderr]},
            )
            process, thread, _, _ = _winapi.CreateProcess(
                str(executable), subprocess.list2cmdline(command), None, None, True,
                _CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW, env,
                os.fsdecode(cwd) if cwd is not None else None, startup,
            )
            native.callback(_winapi.CloseHandle, process)
            try:
                if not _kernel.AssignProcessToJobObject(job, process):
                    raise ctypes.WinError(ctypes.get_last_error())
                if _kernel.ResumeThread(thread) == _THREAD_ERROR:
                    raise ctypes.WinError(ctypes.get_last_error())
            except BaseException:
                # A rejected assignment leaves a suspended process outside the job.
                _winapi.TerminateProcess(process, 1)
                raise
            finally:
                _winapi.CloseHandle(thread)
            self._job = job
            self._process = process
            native.pop_all()
            parent_streams.pop_all()

    def poll(self):
        if self.returncode is None and _winapi.WaitForSingleObject(self._process, 0) == _winapi.WAIT_OBJECT_0:
            self.returncode = _winapi.GetExitCodeProcess(self._process)
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            milliseconds = _winapi.INFINITE if timeout is None else max(0, math.ceil(timeout * 1000))
            if _winapi.WaitForSingleObject(self._process, milliseconds) == _winapi.WAIT_TIMEOUT:
                raise subprocess.TimeoutExpired(self.args, timeout)
            self.returncode = _winapi.GetExitCodeProcess(self._process)
        return self.returncode

    def stop(self):
        with self._job_lock:
            if self._job is not None:
                _winapi.CloseHandle(self._job)
                self._job = None

    def close(self):
        try:
            self.stop()
        finally:
            if self._process is not None:
                _winapi.CloseHandle(self._process)
                self._process = None
