"""Client credentials for ARC's AIP runtime: one token per client, scoped, expiring, revocable.

AIP 0.1 leaves token issuance to the runtime. ARC issues each client (a desktop, a phone, a script)
its own token, so one client can be revoked without touching another, and every request is tied to
the client that made it.

A token is ``arc1.<id>.<secret>``. The registry keeps only a SHA-256 digest of the secret (the
secret is 256 random bits, so a plain digest cannot be reversed or guessed), together with the
client's name, scopes, expiry and revocation time. The registry file is owner-only; the server
refuses to use one that other accounts can read or write.

Scopes:

- ``objectives:read``: read the objectives this client submitted, with their events, artifacts
  and evidence.
- ``objectives:read-all``: read every client's objectives (an operator console).
- ``objectives:write``: submit and cancel objectives.
- ``approvals:decide``: decide approvals. It cannot be combined with ``objectives:write``: the
  credential that asks for work never also approves it. It is issued only to a ``human``
  principal; a token for an ``agent`` (a worker, a model-driven client, a script) can never carry
  it, so approval stays with a person and outside any model.

Each token names its principal kind, ``human`` or ``agent``, when it is issued. Issuing needs the
registry, which only the runtime's own account can open.

Every token expires (at most ``MAX_TTL``). Revocation takes effect on the next request.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path

PRINCIPALS = ("human", "agent")
SCOPES = frozenset({"objectives:read", "objectives:read-all", "objectives:write", "approvals:decide"})
MAX_TTL = 90 * 86400
DEFAULT_TTL = 30 * 86400
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
TOKEN = re.compile(r"^arc1\.(tk-[0-9a-f]{16})\.([A-Za-z0-9_-]{43})$")


class TokenError(ValueError):
    """Refused issuance or registry problem. Authentication failures return None instead."""


@dataclass(frozen=True)
class Client:
    id: str
    name: str
    principal: str
    scopes: frozenset
    expires: float | None = None

    def may(self, scope: str) -> bool:
        return scope in self.scopes


def parse_ttl(text: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", text.strip())
    if not m:
        raise TokenError("give a lifetime such as 12h or 30d")
    seconds = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if not 0 < seconds <= MAX_TTL:
        raise TokenError(f"a token lives between 1 second and {MAX_TTL // 86400} days")
    return seconds


def check_scopes(scopes, principal: str = "agent") -> frozenset:
    if principal not in PRINCIPALS:
        raise TokenError("the principal is human or agent")
    scopes = frozenset(scopes)
    if not scopes:
        raise TokenError("a token needs at least one scope")
    unknown = scopes - SCOPES
    if unknown:
        raise TokenError(f"unknown scope(s): {', '.join(sorted(unknown))}")
    if "approvals:decide" in scopes and "objectives:write" in scopes:
        raise TokenError("approvals:decide cannot be combined with objectives:write")
    if "approvals:decide" in scopes and principal != "human":
        raise TokenError("approvals:decide is issued only to a human principal")
    return scopes


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class Registry:
    def __init__(self, path, create: bool = False):
        self.path = Path(path)
        if create:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        self._check_file()
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("""CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, name TEXT NOT NULL,
            principal TEXT NOT NULL CHECK(principal IN ('human','agent')), scopes TEXT NOT NULL, digest TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
            revoked REAL, last_used REAL, replaces TEXT)""")

    def close(self):
        self.db.close()

    def _check_file(self):
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            raise TokenError("no client registry; issue a client token first")
        if not stat.S_ISREG(info.st_mode):
            raise TokenError("the client registry must be a regular file")
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
            raise TokenError("the client registry must be owned by this account and private to it")

    # ---- issuing ---------------------------------------------------------------------------
    def issue(self, name: str, scopes, ttl: int = DEFAULT_TTL, principal: str = "agent",
              replaces: str | None = None, now: float | None = None) -> tuple[str, str]:
        """Returns (client id, token). The token is shown once and never stored."""
        if not NAME.match(name or ""):
            raise TokenError("a client name is 1-64 letters, digits, spaces, dots, underscores or hyphens")
        scopes = check_scopes(scopes, principal)
        if not 0 < ttl <= MAX_TTL:
            raise TokenError(f"a token lives between 1 second and {MAX_TTL // 86400} days")
        now = time.time() if now is None else now
        cid = "tk-" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO clients(id,name,principal,scopes,digest,created,expires,replaces) VALUES(?,?,?,?,?,?,?,?)",
                        (cid, name, principal, " ".join(sorted(scopes)), _digest(secret), now, now + ttl, replaces))
        return cid, f"arc1.{cid}.{secret}"

    def rotate(self, cid: str, ttl: int | None = None, now: float | None = None) -> tuple[str, str]:
        """Issues a replacement with the same name and scopes, then revokes the old token."""
        row = self._row(cid)
        if row["revoked"] is not None:
            raise TokenError("that token is already revoked; issue a new one")
        now = time.time() if now is None else now
        new = self.issue(row["name"], row["scopes"].split(), ttl or DEFAULT_TTL, row["principal"], replaces=cid, now=now)
        self.revoke(cid, now=now)
        return new

    def revoke(self, cid: str, now: float | None = None) -> None:
        self._row(cid)
        self.db.execute("UPDATE clients SET revoked=? WHERE id=? AND revoked IS NULL", (time.time() if now is None else now, cid))

    def _row(self, cid: str):
        row = self.db.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
        if row is None:
            raise TokenError("no client token with that id")
        return row

    def list(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        out = []
        for r in self.db.execute("SELECT * FROM clients ORDER BY created"):
            state = "revoked" if r["revoked"] is not None else ("expired" if r["expires"] <= now else "active")
            out.append({"id": r["id"], "name": r["name"], "principal": r["principal"], "scopes": r["scopes"].split(), "state": state,
                        "created": r["created"], "expires": r["expires"], "last_used": r["last_used"], "replaces": r["replaces"]})
        return out

    # ---- authenticating --------------------------------------------------------------------
    def authenticate(self, header: str, now: float | None = None) -> Client | None:
        """The client for an ``Authorization`` header, or None. Every failure looks the same."""
        now = time.time() if now is None else now
        m = TOKEN.match(header[len("Bearer "):] if header.startswith("Bearer ") else "")
        candidate = _digest(m.group(2)) if m else _digest("")
        row = self.db.execute("SELECT * FROM clients WHERE id=?", (m.group(1) if m else "",)).fetchone()
        stored = row["digest"] if row else "0" * 64
        if not (hmac.compare_digest(candidate, stored) and m and row):
            return None
        if row["revoked"] is not None or row["expires"] <= now:
            return None
        self.db.execute("UPDATE clients SET last_used=? WHERE id=?", (now, row["id"]))
        if "approvals:decide" in row["scopes"].split() and row["principal"] != "human":
            return None  # defence in depth: never honour a decide scope on an agent token
        return Client(row["id"], row["name"], row["principal"], frozenset(row["scopes"].split()), row["expires"])


def write_token_file(path, token: str) -> None:
    """Writes a token to a new owner-only file; refuses to replace anything."""
    fd = os.open(Path(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(token + "\n")
