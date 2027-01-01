"""Only the maintenance package uses this adapter. Never patch the host os module."""
import os

if os.name == 'nt':
    from . import win_io as os
    from .win_io import fcntl
else:
    import fcntl
