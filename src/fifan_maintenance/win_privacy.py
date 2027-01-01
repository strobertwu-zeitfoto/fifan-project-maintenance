"""Windows security descriptors and cooperative locks for native handles."""
from __future__ import annotations

import ctypes as ct
import errno
import msvcrt
import threading
from contextlib import contextmanager
from ctypes import wintypes as wt


_kernel = ct.WinDLL('kernel32', use_last_error=True)
_security = ct.WinDLL('advapi32', use_last_error=True)
_Ptr = ct.c_void_p
_OutPtr = ct.POINTER(_Ptr)
_DwordOut = ct.POINTER(wt.DWORD)


def _bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


class _SecurityAttributes(ct.Structure):
    _fields_ = [('length', wt.DWORD), ('descriptor', _Ptr), ('inherit_handle', wt.BOOL)]


class _AclSize(ct.Structure):
    _fields_ = [('ace_count', wt.DWORD), ('bytes_in_use', wt.DWORD), ('bytes_free', wt.DWORD)]


class _AllowedAce(ct.Structure):
    _fields_ = [('type', wt.BYTE), ('flags', wt.BYTE), ('size', wt.WORD),
                ('mask', wt.DWORD), ('sid_start', wt.DWORD)]


class _FileId(ct.Structure):
    _fields_ = [('volume', ct.c_uint64), ('identifier', wt.BYTE * 16)]


class _FileAttributes(ct.Structure):
    _fields_ = [('attributes', wt.DWORD), ('reparse_tag', wt.DWORD)]


class _Overlapped(ct.Structure):
    _fields_ = [('internal', ct.c_size_t), ('internal_high', ct.c_size_t),
                ('offset', wt.DWORD), ('offset_high', wt.DWORD), ('event', wt.HANDLE)]


_current_process = _bind(_kernel, 'GetCurrentProcess', wt.HANDLE)
_close_handle = _bind(_kernel, 'CloseHandle', wt.BOOL, wt.HANDLE)
_local_free = _bind(_kernel, 'LocalFree', _Ptr, _Ptr)
_open_process_token = _bind(_security, 'OpenProcessToken', wt.BOOL, wt.HANDLE, wt.DWORD, _OutPtr)
_get_token_info = _bind(_security, 'GetTokenInformation', wt.BOOL, wt.HANDLE, ct.c_int,
                        _Ptr, wt.DWORD, _DwordOut)
_sid_string = _bind(_security, 'ConvertSidToStringSidW', wt.BOOL, _Ptr, _OutPtr)
_make_descriptor = _bind(_security, 'ConvertStringSecurityDescriptorToSecurityDescriptorW',
                         wt.BOOL, wt.LPCWSTR, wt.DWORD, _OutPtr, _DwordOut)
_get_security = _bind(_security, 'GetSecurityInfo', wt.DWORD, wt.HANDLE, ct.c_int,
                      wt.DWORD, _OutPtr, _OutPtr, _OutPtr, _OutPtr, _OutPtr)
_get_control = _bind(_security, 'GetSecurityDescriptorControl', wt.BOOL,
                     _Ptr, ct.POINTER(wt.WORD), _DwordOut)
_get_acl_info = _bind(_security, 'GetAclInformation', wt.BOOL, _Ptr, _Ptr, wt.DWORD, ct.c_int)
_get_ace = _bind(_security, 'GetAce', wt.BOOL, _Ptr, wt.DWORD, _OutPtr)
_equal_sid = _bind(_security, 'EqualSid', wt.BOOL, _Ptr, _Ptr)
_file_info = _bind(_kernel, 'GetFileInformationByHandleEx', wt.BOOL,
                   wt.HANDLE, ct.c_int, _Ptr, wt.DWORD)
_create_mutex = _bind(_kernel, 'CreateMutexW', wt.HANDLE, _Ptr, wt.BOOL, wt.LPCWSTR)
_wait = _bind(_kernel, 'WaitForSingleObject', wt.DWORD, wt.HANDLE, wt.DWORD)
_release_mutex = _bind(_kernel, 'ReleaseMutex', wt.BOOL, wt.HANDLE)
_lock_file = _bind(_kernel, 'LockFileEx', wt.BOOL, wt.HANDLE, wt.DWORD, wt.DWORD,
                   wt.DWORD, wt.DWORD, ct.POINTER(_Overlapped))
_unlock_file = _bind(_kernel, 'UnlockFileEx', wt.BOOL, wt.HANDLE, wt.DWORD,
                     wt.DWORD, wt.DWORD, ct.POINTER(_Overlapped))

_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_LOCK_VIOLATION = 33
_OWNER_SECURITY_INFORMATION = 0x0001
_DACL_SECURITY_INFORMATION = 0x0004
_SE_FILE_OBJECT = 1
_SE_DACL_PROTECTED = 0x1000
_ACL_SIZE_INFORMATION = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_OBJECT_INHERIT_ACE = 0x01
_CONTAINER_INHERIT_ACE = 0x02
_INHERITED_ACE = 0x10
_FILE_ALL_ACCESS = 0x001F01FF
_FILE_ATTRIBUTE_TAG_INFO = 9
_FILE_ID_INFO = 18
_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_LOCKFILE_FAIL_IMMEDIATELY = 0x01
_LOCKFILE_EXCLUSIVE_LOCK = 0x02
_WAIT_OBJECT_0 = 0x0000
_WAIT_ABANDONED = 0x0080
_WAIT_TIMEOUT = 0x0102
_WAIT_FAILED = 0xFFFFFFFF
_INFINITE = 0xFFFFFFFF
_LOCK_LENGTH = 0xFFFFFFFF


def _checked(result):
    if not result:
        raise ct.WinError(ct.get_last_error())


@contextmanager
def _current_sid():
    token = _Ptr()
    _checked(_open_process_token(_current_process(), _TOKEN_QUERY, ct.byref(token)))
    try:
        size = wt.DWORD()
        if not _get_token_info(token, _TOKEN_USER, None, 0, ct.byref(size)):
            error = ct.get_last_error()
            if error != _ERROR_INSUFFICIENT_BUFFER:
                raise ct.WinError(error)
        buffer = ct.create_string_buffer(size.value)
        _checked(_get_token_info(token, _TOKEN_USER, buffer, size, ct.byref(size)))
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first member is PSID.
        yield _Ptr.from_buffer(buffer)
    finally:
        _close_handle(token)


@contextmanager
def private_security():
    """Yield a SECURITY_ATTRIBUTES pointer for a new private file or directory."""
    with _current_sid() as sid:
        string = _Ptr()
        _checked(_sid_string(sid, ct.byref(string)))
        try:
            user = ct.wstring_at(string)
        finally:
            _local_free(string)
    descriptor = _Ptr()
    # Match the process user even when the token's default owner is Administrators.
    # D:P prevents inheriting an unrelated parent's ACEs. OI and CI let children
    # inherit the same access when created without explicit security attributes.
    _checked(_make_descriptor(f'O:{user}D:P(A;OICI;FA;;;{user})', 1,
                              ct.byref(descriptor), None))
    try:
        attributes = _SecurityAttributes(ct.sizeof(_SecurityAttributes), descriptor, False)
        yield ct.cast(ct.pointer(attributes), _Ptr)
    finally:
        _local_free(descriptor)


def require_private(handle: int, directory: bool) -> None:
    """Require current user ownership and a sole owner-only full-access ACE."""
    if bool(_attributes(handle) & _FILE_ATTRIBUTE_DIRECTORY) != directory:
        raise ValueError('Windows private object has an unexpected type')
    owner, dacl, descriptor = _Ptr(), _Ptr(), _Ptr()
    error = _get_security(handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                          ct.byref(owner), None, ct.byref(dacl), None, ct.byref(descriptor))
    if error:
        raise ct.WinError(error)
    try:
        with _current_sid() as sid:
            if not owner or not _equal_sid(owner, sid):
                raise ValueError('Windows object is not owned by the current user')
            if not dacl:
                raise ValueError('Windows object has no private DACL')
            _require_owner_ace(dacl, descriptor, sid, directory)
    finally:
        _local_free(descriptor)


def _require_owner_ace(dacl, descriptor, sid, directory):
    size = _AclSize()
    _checked(_get_acl_info(dacl, ct.byref(size), ct.sizeof(size), _ACL_SIZE_INFORMATION))
    if size.ace_count != 1:
        raise ValueError('Windows private DACL requires one owner access entry')
    entry = _Ptr()
    _checked(_get_ace(dacl, 0, ct.byref(entry)))
    ace = _AllowedAce.from_address(entry.value)
    inheritable = _OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE
    if (ace.size < _AllowedAce.sid_start.offset + 8
            or ace.type != _ACCESS_ALLOWED_ACE_TYPE or ace.mask != _FILE_ALL_ACCESS
            or ace.flags & ~(inheritable | _INHERITED_ACE)
            or (directory and (ace.flags & inheritable) != inheritable)):
        raise ValueError('Windows private DACL has unexpected owner permissions')
    ace_sid = entry.value + _AllowedAce.sid_start.offset
    if not _equal_sid(ace_sid, sid):
        raise ValueError('Windows private DACL grants access to a different identity')
    control, revision = wt.WORD(), wt.DWORD()
    _checked(_get_control(descriptor, ct.byref(control), ct.byref(revision)))
    if not (control.value & _SE_DACL_PROTECTED or ace.flags & _INHERITED_ACE):
        raise ValueError('Windows private DACL is neither protected nor inherited')


def _directory_id(handle):
    info = _FileId()
    _checked(_file_info(handle, _FILE_ID_INFO, ct.byref(info), ct.sizeof(info)))
    return f'{info.volume:016x}-{bytes(info.identifier).hex()}'


def _attributes(handle):
    attrs = _FileAttributes()
    _checked(_file_info(handle, _FILE_ATTRIBUTE_TAG_INFO, ct.byref(attrs), ct.sizeof(attrs)))
    if attrs.attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError('Windows reparse points are not allowed')
    return attrs.attributes


def _busy():
    return BlockingIOError(errno.EAGAIN, 'Windows maintenance lock is already held')


class FileLocks:
    """Cooperative directory mutexes and byte range locks on synchronous file handles."""

    LOCK_SH = 1
    LOCK_EX = 2
    LOCK_NB = 4
    LOCK_UN = 8

    _guard = threading.Lock()
    _held_directories = {}
    _held_files = {}

    def flock(self, fd, operation):
        if operation == self.LOCK_UN:
            self.release(fd)
            return
        mode = operation & ~self.LOCK_NB
        if mode not in (self.LOCK_SH, self.LOCK_EX):
            raise ValueError('invalid Windows lock operation')
        with self._guard:
            if fd in self._held_directories or fd in self._held_files:
                raise ValueError('a Windows lock is already held on this descriptor')
        handle = msvcrt.get_osfhandle(fd)
        nonblocking = bool(operation & self.LOCK_NB)
        if _attributes(handle) & _FILE_ATTRIBUTE_DIRECTORY:
            self._lock_directory(fd, handle, nonblocking)
        else:
            self._lock_regular_file(fd, handle, mode == self.LOCK_EX, nonblocking)

    def _lock_directory(self, fd, handle, nonblocking):
        # Directories have no byte range to lock. Serialize shared requests too,
        # using the volume and open file ID across paths, processes and sessions.
        identity = _directory_id(handle)
        thread = threading.get_ident()
        with self._guard:
            if any(held_id == identity and owner == thread
                   for _, held_id, owner in self._held_directories.values()):
                # Win32 mutexes are recursive on a thread, unlike these locks.
                if nonblocking:
                    raise _busy()
                raise OSError(errno.EDEADLK, 'Windows directory lock is already held by this thread')
        mutex = _create_mutex(None, False, f'Global\\FifanMaintenance-{identity}')
        _checked(mutex)
        try:
            state = _wait(mutex, 0 if nonblocking else _INFINITE)
            if state == _WAIT_TIMEOUT:
                raise _busy()
            if state == _WAIT_FAILED:
                raise ct.WinError(ct.get_last_error())
            # The OS grants ownership on abandonment. The caller can recover
            # through the same guarded journal checks used after a POSIX crash.
            if state not in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
                raise OSError(f'unexpected Windows directory lock result {state}')
            with self._guard:
                self._held_directories[fd] = mutex, identity, thread
        except BaseException:
            _close_handle(mutex)
            raise

    def _lock_regular_file(self, fd, handle, exclusive, nonblocking):
        flags = _LOCKFILE_EXCLUSIVE_LOCK if exclusive else 0
        if nonblocking:
            flags |= _LOCKFILE_FAIL_IMMEDIATELY
        if not _lock_file(handle, flags, 0, _LOCK_LENGTH, _LOCK_LENGTH, ct.byref(_Overlapped())):
            error = ct.get_last_error()
            if error == _ERROR_LOCK_VIOLATION:
                raise _busy()
            raise ct.WinError(error)
        with self._guard:
            self._held_files[fd] = handle

    def release(self, fd):
        """Release any lock on fd before its CRT descriptor is closed."""
        with self._guard:
            directory = self._held_directories.get(fd)
            if directory is not None:
                mutex, _, thread = directory
                if thread != threading.get_ident():
                    raise OSError(errno.EPERM, 'Windows directory lock must be released by its owner thread')
                _checked(_release_mutex(mutex))
                del self._held_directories[fd]
                _checked(_close_handle(mutex))
            handle = self._held_files.get(fd)
            if handle is not None:
                _checked(_unlock_file(handle, 0, _LOCK_LENGTH, _LOCK_LENGTH, ct.byref(_Overlapped())))
                del self._held_files[fd]
