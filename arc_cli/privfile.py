"""Reading owner-only credential files without a check-then-use race.

The file is opened first (refusing to follow a symlink) and the checks are made on the open
descriptor, so the file that was checked is the file that is read.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


def read_private_bytes(path: str | os.PathLike, limit: int = 65536) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(Path(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("credential must be a regular file")
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
            raise ValueError("credential must be an owner-only file owned by this account")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(65536, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                raise ValueError("credential file is too large")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_private_text(path: str | os.PathLike, limit: int = 65536) -> str:
    return read_private_bytes(path, limit).decode("utf-8")
