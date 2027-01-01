"""Local Windows volumes only. Keep parents pinned while operating on their children."""
from __future__ import annotations

import contextlib
import ctypes as c
from ctypes import wintypes as w
import errno
import msvcrt
import os as _os
from pathlib import Path
from .win_privacy import FileLocks, private_security, require_private as _require_private

fcntl = FileLocks()
# A child directory retains the parent chain even after the caller advances
# its walk. This avoids reopening an unpinned ancestor via a replaced name.
_parents = {}

O_DIRECTORY = 1 << 25
O_NOFOLLOW = 1 << 26
O_NONBLOCK = 1 << 27
_kernel = c.WinDLL('kernel32', use_last_error=True)
_INVALID = c.c_void_p(-1).value
_DIRECTORY = 0x10
_REPARSE = 0x400
_BACKUP_SEMANTICS = 0x02000000
_OPEN_REPARSE_POINT = 0x00200000


def __getattr__(key):
    return getattr(_os, key)


def _api(name, result, *args):
    fn = getattr(_kernel, name)
    fn.argtypes, fn.restype = args, result
    return fn


_create = _api('CreateFileW', w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p,
               w.DWORD, w.DWORD, w.HANDLE)
_close = _api('CloseHandle', w.BOOL, w.HANDLE)
_info = _api('GetFileInformationByHandleEx', w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
_final = _api('GetFinalPathNameByHandleW', w.DWORD, w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
_mkdir = _api('CreateDirectoryW', w.BOOL, w.LPCWSTR, c.c_void_p)
_move = _api('MoveFileExW', w.BOOL, w.LPCWSTR, w.LPCWSTR, w.DWORD)
_drive = _api('GetDriveTypeW', w.UINT, w.LPCWSTR)
_set = _api('SetFileInformationByHandle', w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)


class ReparsePointError(OSError, ValueError):
    """The path would traverse a junction or another reparse point."""


class PathAliasError(OSError, ValueError):
    """The opened object has a different canonical spelling."""


def validate_component(value):
    if (not isinstance(value, str) or not value or len(value.encode('utf-16-le')) > 510
            or value[-1] in '. '
            or any(ord(x) < 32 or x in '<>:"/\\|?*' for x in value)):
        raise ValueError('invalid Windows path component')
    if (_os.path.isreserved(value) if hasattr(_os.path, 'isreserved') else Path(value).is_reserved()):
        raise ValueError('reserved Windows path component')


def _attributes(handle):
    pair = (w.DWORD * 2)()
    if not _info(handle, 9, pair, c.sizeof(pair)):  # FileAttributeTagInfo
        raise c.WinError(c.get_last_error())
    if pair[0] & _REPARSE:
        raise ReparsePointError('Windows reparse points are not allowed')
    return pair[0]


def _canonical(handle):
    buf = c.create_unicode_buffer(32768)
    n = _final(handle, buf, len(buf), 0)
    if not n or n >= len(buf):
        raise c.WinError(c.get_last_error())
    return buf.value.removeprefix('\\\\?\\')


def fd_path(fd):
    handle = msvcrt.get_osfhandle(fd)
    _attributes(handle)
    return _canonical(handle)


def _root(path):
    if (not path.is_absolute() or len(path.drive) != 2 or not path.drive[0].isascii()
            or not path.drive[0].isalpha() or _drive(path.anchor) != 3):
        raise ValueError('local fixed drive required')
    for part in path.parts[1:]:
        validate_component(part)


def _handle(path, directory, *, creating=False, private=False, metadata=False):
    # Open the object itself. Do not allow peers to rename pinned directories.
    access = 0x20081 if directory else 0x20080 if metadata else (0xC0000000 if creating else 0x80000000)
    share = 3 if directory else (7 if metadata else 1)
    flags = _OPEN_REPARSE_POINT | _BACKUP_SEMANTICS
    if creating:
        flags |= 0x80000000  # FILE_FLAG_WRITE_THROUGH
    with private_security() if private else contextlib.nullcontext() as sa:
        h = _create(str(path), access, share, sa, 1 if creating else 3, flags, None)
        error = c.get_last_error()
    if h == _INVALID:
        raise c.WinError(error)
    try:
        attrs = _attributes(h)
        if directory is not None and bool(attrs & _DIRECTORY) != directory:
            raise NotADirectoryError(str(path)) if directory else IsADirectoryError(str(path))
        if _canonical(h) != str(path):
            raise PathAliasError('alternate Windows spelling or changed path')
        if private:
            _require_private(h, False)
        return h
    except BaseException:
        _close(h)
        raise


def validate_path(path):
    path = Path(path).absolute()
    _root(path)
    with contextlib.ExitStack() as stack:
        current = Path(path.anchor)
        for i, part in enumerate(path.parts[1:], 2):
            current /= part
            try:
                h = _handle(current, True if i < len(path.parts) else None, metadata=True)
            except FileNotFoundError:
                return
            stack.callback(_close, h)


def _child(fd, name):
    validate_component(name)
    if not _attributes(msvcrt.get_osfhandle(fd)) & _DIRECTORY:
        raise NotADirectoryError()
    return Path(fd_path(fd)) / name


def open(path, flags, mode=0o777, *, dir_fd=None):
    directory = bool(flags & O_DIRECTORY)
    creating = bool(flags & _os.O_CREAT)
    if dir_fd is None:
        target = Path(path)
        _root(target)
        if target != Path(target.anchor) or not directory:
            raise ValueError('open a volume root before walking components')
    else:
        target = _child(dir_fd, path)
    if creating != bool(flags & _os.O_EXCL) or creating != bool(flags & _os.O_WRONLY):
        raise ValueError('only exclusive creation or read-only access supported')
    handle = _handle(target, directory, creating=creating, private=creating and mode == 0o600)
    try:
        fd = msvcrt.open_osfhandle(handle, _os.O_BINARY | _os.O_NOINHERIT |
                                  (_os.O_RDWR if creating else _os.O_RDONLY))
    except BaseException:
        _close(handle)
        raise

    if directory and dir_fd is not None:
        try:
            _parents[fd] = dup(dir_fd)
        except BaseException:
            _os.close(fd)
            raise
    return fd


def dup(fd):
    duplicate = _os.dup(fd)
    try:
        if fd in _parents:
            _parents[duplicate] = dup(_parents[fd])
        return duplicate
    except BaseException:
        _os.close(duplicate)
        raise


supports_dir_fd = {open}


def close(fd):
    try:
        fcntl.release(fd)
    finally:
        parent = _parents.pop(fd, None)
        try:
            _os.close(fd)
        finally:
            if parent is not None:
                close(parent)


def require_private(fd, directory):
    _require_private(msvcrt.get_osfhandle(fd), directory)


def stat(path, *, dir_fd=None, follow_symlinks=True):
    if dir_fd is None:
        return _os.stat(path, follow_symlinks=follow_symlinks)
    target = _child(dir_fd, path)
    # Windows stat(path) may expose birth time as ctime while fstat reports
    # ChangeTime. Query both names and open files through the handle API.
    h = _handle(target, None, metadata=True)
    try:
        fd = msvcrt.open_osfhandle(h, _os.O_RDONLY | _os.O_NOINHERIT)
    except BaseException:
        _close(h)
        raise
    try:
        return _os.fstat(fd)
    finally:
        _os.close(fd)


def mkdir(path, mode=0o777, *, dir_fd):
    target = _child(dir_fd, path)
    with private_security() if mode == 0o700 else contextlib.nullcontext() as sa:
        if not _mkdir(str(target), sa):
            raise c.WinError(c.get_last_error())
    if mode == 0o700:
        h = _handle(target, True)
        try:
            _require_private(h, True)
        finally:
            _close(h)


def fsync(fd):
    # Windows has no POSIX directory fsync. File writes and renames use write-through.
    if not _attributes(msvcrt.get_osfhandle(fd)) & _DIRECTORY:
        _os.fsync(fd)


def fchmod(fd, mode):
    if mode not in (0o600, 0o644, 0o666, 0o444):
        raise ValueError('unsupported Windows permission mode')
    if mode == 0o600:
        require_private(fd, False)
    h = msvcrt.get_osfhandle(fd)
    attrs = _attributes(h)
    wanted = (attrs | 1) if mode == 0o444 else (attrs & ~1)
    if wanted != attrs:
        basic = (c.c_int64 * 5)(0, 0, 0, 0, wanted)
        if not _set(h, 0, basic, c.sizeof(basic)):
            raise c.WinError(c.get_last_error())


def _move_file(src_fd, src, dst_fd, dst, flags):
    a, b = _child(src_fd, src), _child(dst_fd, dst)
    stat(src, dir_fd=src_fd, follow_symlinks=False)
    if flags & 1:
        try:
            stat(dst, dir_fd=dst_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
    if not _move(str(a), str(b), flags | 8):
        raise c.WinError(c.get_last_error())


def replace(src, dst, *, src_dir_fd, dst_dir_fd):
    _move_file(src_dir_fd, src, dst_dir_fd, dst, 1)


def rename_exclusive(src_fd, src, dst_fd, dst):
    _move_file(src_fd, src, dst_fd, dst, 0)


def link(src, dst, *, src_dir_fd, dst_dir_fd, follow_symlinks=False):
    if follow_symlinks:
        raise ValueError('cannot follow Windows links')
    stat(src, dir_fd=src_dir_fd, follow_symlinks=False)
    _os.link(_child(src_dir_fd, src), _child(dst_dir_fd, dst))


def unlink(name, *, dir_fd):
    stat(name, dir_fd=dir_fd, follow_symlinks=False)
    _os.unlink(_child(dir_fd, name))


def rmdir(name, *, dir_fd):
    stat(name, dir_fd=dir_fd, follow_symlinks=False)
    _os.rmdir(_child(dir_fd, name))


def scandir(fd):
    return _os.scandir(fd_path(fd) if isinstance(fd, int) else fd)


def fwalk(top, *, follow_symlinks=False, onerror=None):
    if follow_symlinks:
        raise ValueError('cannot follow Windows links')
    def visit(path, parent=None):
        try:
            if parent is None:
                from .changes import _open_directory
                fd = _open_directory(path)
            else:
                fd = open(path.name, O_DIRECTORY | O_NOFOLLOW, dir_fd=parent)
        except OSError as exc:
            if onerror:
                onerror(exc)
            return
        try:
            dirs, files = [], []
            try:
                with scandir(fd) as entries:
                    for item in entries:
                        if item.stat(follow_symlinks=False).st_file_attributes & _REPARSE:
                            if onerror:
                                onerror(ReparsePointError(errno.ELOOP, 'reparse point in enumeration', item.path))
                            continue
                        (dirs if item.is_dir(follow_symlinks=False) else files).append(item.name)
            except OSError as exc:
                if onerror:
                    onerror(exc)
                return
            yield str(path), dirs, files, fd
            for child in dirs:
                validate_component(child)
                yield from visit(path / child, fd)
        finally:
            close(fd)
    yield from visit(Path(top))


def walk(top, *, followlinks=False, onerror=None):
    for base, dirs, names, _ in fwalk(top, follow_symlinks=followlinks, onerror=onerror):
        yield base, dirs, names
