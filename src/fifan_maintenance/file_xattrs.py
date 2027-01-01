"""Copy readable filesystem attributes across a descriptor-relative replacement."""
from __future__ import annotations

import errno
import os
import sys
from functools import lru_cache


@lru_cache(maxsize=1)
def _darwin_api():
    # CPython on macOS does not expose the xattr calls. Use the system library,
    # preserving the open-file identity without falling back to path lookups.
    import ctypes

    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    library.flistxattr.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    library.flistxattr.restype = ctypes.c_ssize_t
    library.fgetxattr.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int)
    library.fgetxattr.restype = ctypes.c_ssize_t
    library.fsetxattr.argtypes = library.fgetxattr.argtypes
    library.fsetxattr.restype = ctypes.c_int
    return library


def _darwin_read(read, limit):
    import ctypes

    size = read(None, 0)
    if size < 0:
        raise OSError(ctypes.get_errno(), "cannot read extended attributes")
    if size > limit:
        raise ValueError("extended attributes exceed change limit")
    buffer = ctypes.create_string_buffer(max(1, size))
    actual = read(buffer, len(buffer))
    if actual < 0:
        raise OSError(ctypes.get_errno(), "cannot read extended attributes")
    if actual != size:
        raise ValueError("extended attributes changed during read")
    return buffer.raw[:actual]


def _list(fd, limit):
    if sys.platform == "darwin":
        api = _darwin_api()
        # The default flags exclude filesystem compression internals.
        names = _darwin_read(lambda buffer, size: api.flistxattr(fd, buffer, size, 0), limit)
        return names[:-1].split(b"\0") if names else []
    if hasattr(os, "listxattr"):
        return [os.fsencode(name) for name in os.listxattr(fd)]
    raise OSError(errno.ENOTSUP, "extended attribute inspection is unavailable")


def _get(fd, name, limit):
    if sys.platform == "darwin":
        api = _darwin_api()
        return _darwin_read(lambda buffer, size: api.fgetxattr(fd, name, buffer, size, 0, 0), limit)
    return os.getxattr(fd, name)


def _set(fd, name, value):
    if sys.platform == "darwin":
        import ctypes

        if _darwin_api().fsetxattr(fd, name, value, len(value), 0, 0) < 0:
            raise OSError(ctypes.get_errno(), "cannot write extended attribute")
    else:
        os.setxattr(fd, name, value)


def _read(fd, limit):
    names = _list(fd, limit)
    remaining = limit - sum(len(name) + 1 for name in names)
    attributes = {}
    for name in names:
        if remaining < 0:
            raise ValueError("extended attributes exceed change limit")
        value = _get(fd, name, remaining)
        remaining -= len(value)
        if remaining < 0:
            raise ValueError("extended attributes exceed change limit")
        attributes[name] = value
    return attributes


@lru_cache(maxsize=1)
def _windows_api():
    import ctypes as c
    from ctypes import wintypes as w

    kernel = c.WinDLL('kernel32', use_last_error=True)
    security = c.WinDLL('advapi32', use_last_error=True)
    nt = c.WinDLL('ntdll')
    pointer = c.POINTER(c.c_void_p)
    kernel.GetFileInformationByHandleEx.argtypes = (w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
    kernel.GetFileInformationByHandleEx.restype = w.BOOL
    kernel.LocalFree.argtypes = (c.c_void_p,)
    kernel.LocalFree.restype = c.c_void_p
    security.GetSecurityInfo.argtypes = (w.HANDLE, c.c_int, w.DWORD, pointer, pointer, pointer, pointer, pointer)
    security.GetSecurityInfo.restype = w.DWORD
    security.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = (
        c.c_void_p, w.DWORD, w.DWORD, pointer, c.POINTER(w.DWORD))
    security.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = w.BOOL
    nt.NtQueryInformationFile.argtypes = (w.HANDLE, c.c_void_p, c.c_void_p, w.ULONG, c.c_int)
    nt.NtQueryInformationFile.restype = c.c_long
    nt.RtlNtStatusToDosError.argtypes = (c.c_long,)
    nt.RtlNtStatusToDosError.restype = w.ULONG
    return kernel, security, nt


def require_no_windows_ads(fd, *, directory=False):
    """Accept only the default data stream of the exact open Windows object."""
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt

    kernel, _, _ = _windows_api()
    streams = c.create_string_buffer(4096)
    if not kernel.GetFileInformationByHandleEx(msvcrt.get_osfhandle(fd), 7, streams, c.sizeof(streams)):
        error = c.get_last_error()
        if directory and error == 38:  # ERROR_HANDLE_EOF: no directory data streams
            return
        raise c.WinError(error)
    # FILE_STREAM_INFO names start after two DWORDs and two LARGE_INTEGERs.
    next_offset, length = c.cast(streams, c.POINTER(w.DWORD))[:2]
    default = '::$DATA'.encode('utf-16-le')
    if next_offset or length != len(default) or streams.raw[24:24 + length] != default:
        raise ValueError('cannot safely preserve Windows alternate data streams')


def _windows_metadata(fd):
    """Read metadata from the exact open file before allowing replacement."""
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt

    kernel, security, nt = _windows_api()
    handle = msvcrt.get_osfhandle(fd)

    class BasicInfo(c.Structure):
        _fields_ = [(name, c.c_longlong) for name in ('creation', 'access', 'write', 'change')]
        _fields_.append(('attributes', w.DWORD))

    basic = BasicInfo()
    if not kernel.GetFileInformationByHandleEx(handle, 0, c.byref(basic), c.sizeof(basic)):  # FileBasicInfo
        raise c.WinError(c.get_last_error())
    # Plain files can carry the ordinary read-only, archive and normal flags.
    if basic.attributes & ~(0x01 | 0x20 | 0x80):
        raise ValueError('cannot safely preserve Windows file attributes')

    require_no_windows_ads(fd)

    # IO_STATUS_BLOCK contains a native pointer-sized union and length.
    io_status = (c.c_size_t * 2)()
    ea_size = w.ULONG()
    status = nt.NtQueryInformationFile(handle, io_status, c.byref(ea_size), c.sizeof(ea_size), 7)  # FileEaInformation
    if status != 0:
        raise c.WinError(nt.RtlNtStatusToDosError(status))
    if ea_size.value:
        raise ValueError('cannot safely preserve Windows extended attributes')

    # Owner, group, discretionary access control, and mandatory integrity label
    # must already match the replacement inherited from the parent directory.
    security_info = 0x01 | 0x02 | 0x04 | 0x10
    descriptor, serialized = c.c_void_p(), c.c_void_p()
    try:
        result = security.GetSecurityInfo(handle, 1, security_info, None, None, None, None, c.byref(descriptor))
        if result:
            raise c.WinError(result)
        # The requested integrity label is returned in the descriptor's SACL.
        if not security.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, security_info | 0x08, c.byref(serialized), None):
            raise c.WinError(c.get_last_error())
        return bool(basic.attributes & 0x01), c.wstring_at(serialized)
    finally:
        if serialized:
            kernel.LocalFree(serialized)
        if descriptor:
            kernel.LocalFree(descriptor)


def copy_xattrs(source, candidate, limit):
    """Keep live xattrs, including edits made after the change was applied."""
    if sys.platform == 'win32':
        if _windows_metadata(source) != _windows_metadata(candidate):
            raise ValueError('cannot safely preserve Windows permissions')
        return
    expected = _read(source, limit)
    existing = _read(candidate, limit)
    for name, value in expected.items():
        if existing.get(name) != value:
            # Never attach a different security label/capability/signature to
            # newly written content. The filesystem may already set a label.
            if name.startswith(b"security.") and sys.platform != "darwin":
                raise ValueError("cannot safely preserve security extended attribute")
            _set(candidate, name, value)
    if _read(candidate, limit) != expected:
        raise ValueError("cannot preserve extended attributes")
