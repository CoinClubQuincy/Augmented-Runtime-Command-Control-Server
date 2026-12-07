#!/usr/bin/env python3
"""Render ARC's systemd unit templates for the account that runs ARC on this host.

The units in systemd/ name no host account. They carry @ARC_USER@ and @ARC_HOME@, which this
script fills in, writing finished units to an output directory for review before install:

    python3 scripts/render-systemd-units.py --user arc --out /tmp/arc-units
    sudo install -m 0644 /tmp/arc-units/*.service /tmp/arc-units/*.timer /etc/systemd/system/

Nothing is installed or enabled here.
"""
from __future__ import annotations

import argparse
import pwd
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACCOUNT = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def render(text: str, user: str, home: str) -> str:
    out = text.replace("@ARC_USER@", user).replace("@ARC_HOME@", home)
    if "@ARC_" in out:
        raise ValueError("unrendered placeholder remains")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--user", required=True, help="account that runs ARC")
    ap.add_argument("--home", help="that account's home (default: from the account database)")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    if not ACCOUNT.match(a.user):
        print("invalid account name", file=sys.stderr)
        return 2
    home = a.home or pwd.getpwnam(a.user).pw_dir
    if not home.startswith("/") or any(c in home for c in "\n\r\t @"):
        print("invalid home directory", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    for unit in sorted((ROOT / "systemd").iterdir()):
        if unit.suffix in {".service", ".timer"}:
            (a.out / unit.name).write_text(render(unit.read_text(), a.user, home.rstrip("/")))
            print(a.out / unit.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
