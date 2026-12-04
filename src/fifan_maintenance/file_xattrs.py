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


def copy_xattrs(source, candidate, limit):
    """Keep live xattrs, including edits made after the change was applied."""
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
