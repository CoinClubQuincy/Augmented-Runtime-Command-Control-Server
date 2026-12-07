"""Owner-only JSONL logs and safe error text.

ARC's event and confrontation logs record what was attempted, by whom, and why it was refused.
They must not become a second place where secrets live, so every record is scrubbed of known
secret shapes before it is written, the file is created owner-only (0600) in an owner-only
folder, and a symlink or another account's file in its place is refused rather than followed.

Error messages are reduced the same way: a timed-out or failed child process is described by its
program name and outcome, never by its full argument vector.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

from .redact import scrub, scrub_obj


def error_text(exc: BaseException) -> str:
    """A loggable description of ``exc``: no argv, secret shapes scrubbed."""
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{_program(exc.cmd)} timed out after {exc.timeout:g}s"
    if isinstance(exc, subprocess.CalledProcessError):
        return f"{_program(exc.cmd)} exited {exc.returncode}"
    return scrub(str(exc))[:2000]


def _program(cmd: Any) -> str:
    first = cmd[0] if isinstance(cmd, (list, tuple)) and cmd else cmd
    return Path(str(first)).name or "program"


def append_jsonl(path: str | os.PathLike, record: dict[str, Any]) -> bool:
    """Appends one scrubbed record. Returns False (and writes nothing) if the file is unsafe."""
    p = Path(path)
    try:
        if not p.parent.exists():
            p.parent.mkdir(parents=True, mode=0o700)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(p, flags, 0o600)
    except OSError:
        return False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (hasattr(os, "getuid") and info.st_uid != os.getuid()):
            return False
        if os.name == "posix" and info.st_mode & 0o077:
            os.fchmod(fd, 0o600)
        line = json.dumps(scrub_obj(record), separators=(",", ":"), default=str) + "\n"
        os.write(fd, line.encode("utf-8"))
        return True
    except OSError:
        return False
    finally:
        os.close(fd)
