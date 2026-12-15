"""Conservative shared admission for explicitly verified zero-cost provider calls.

No network, billing, credential access or external action is performed here.
The caller must use one canonical scope per actual shared provider allowance.
"""
from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import dataclass
from typing import Callable


class QuotaDenied(PermissionError):
    pass


@dataclass(frozen=True)
class Allowance:
    scope: str
    start: int
    end: int
    verified_at: int
    verified_until: int
    cap: int
    max_charge_microusd: int | None
    paid_fallback_disabled: bool
    use_permitted: bool
    evidence_digest: str


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def _id(value: str) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def install_quota_schema(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS provider_quota_windows (
            scope TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL,
            cap INTEGER NOT NULL CHECK(cap >= 0),
            PRIMARY KEY(scope, start), CHECK(start < end)
        );
        CREATE TABLE IF NOT EXISTS provider_quota_attempts (
            attempt_id TEXT PRIMARY KEY, scope TEXT NOT NULL, start INTEGER NOT NULL,
            reserved_at INTEGER NOT NULL, evidence_digest TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK(outcome IN ('reserved','success','failed','unknown')),
            FOREIGN KEY(scope,start) REFERENCES provider_quota_windows(scope,start)
        );
        CREATE INDEX IF NOT EXISTS provider_quota_usage
            ON provider_quota_attempts(scope,start);
    """)


class FreeQuotaLedger:
    """One durable admission per attempt; failures never refund local allowance."""

    def __init__(self, db: sqlite3.Connection, *, clock: Callable[[], float] = time.time):
        self.db, self.clock = db, clock

    def _begin(self) -> None:
        if self.db.in_transaction:
            raise QuotaDenied("quota admission requires an independent transaction")
        self.db.execute("BEGIN IMMEDIATE")

    def reserve(self, policy: Allowance, attempt_id: str) -> dict:
        if not _id(policy.scope) or not _id(attempt_id):
            raise QuotaDenied("invalid opaque quota scope or attempt ID")
        if any(type(v) is not int for v in (policy.start, policy.end, policy.verified_at,
                                           policy.verified_until, policy.cap)):
            raise QuotaDenied("unverified quota window or cap")
        if (policy.cap < 0 or type(policy.max_charge_microusd) is not int or
                policy.max_charge_microusd != 0 or policy.paid_fallback_disabled is not True or
                policy.use_permitted is not True or not isinstance(policy.evidence_digest, str) or
                not _DIGEST.fullmatch(policy.evidence_digest)):
            raise QuotaDenied("zero cost, fallback, permission or entitlement evidence unverified")
        self._begin()
        try:
            now = int(self.clock())
            if not (policy.start <= now < policy.end and
                    policy.start <= policy.verified_at <= now < policy.verified_until <= policy.end):
                raise QuotaDenied("stale or inactive entitlement")
            if self.db.execute("SELECT 1 FROM provider_quota_attempts WHERE attempt_id=?", (attempt_id,)).fetchone():
                raise QuotaDenied("attempt already reserved; reconcile rather than repeat")
            overlapping = self.db.execute("""SELECT start,end,cap FROM provider_quota_windows
                WHERE scope=? AND start < ? AND end > ?""", (policy.scope, policy.end, policy.start)).fetchall()
            if overlapping and (len(overlapping) != 1 or tuple(overlapping[0][:2]) != (policy.start, policy.end)):
                raise QuotaDenied("overlapping quota windows; reconcile verified reset")
            if overlapping:
                cap = min(int(overlapping[0][2]), policy.cap)
                self.db.execute("UPDATE provider_quota_windows SET cap=? WHERE scope=? AND start=?",
                                (cap, policy.scope, policy.start))
            else:
                cap = policy.cap
                self.db.execute("INSERT INTO provider_quota_windows VALUES(?,?,?,?)",
                                (policy.scope, policy.start, policy.end, cap))
            used = self.db.execute("SELECT COUNT(*) FROM provider_quota_attempts WHERE scope=? AND start=?",
                                   (policy.scope, policy.start)).fetchone()[0]
            if used >= cap:
                self.db.commit()  # keep tightened caps even when this attempt is refused
                raise QuotaDenied("verified local quota exhausted")
            self.db.execute("INSERT INTO provider_quota_attempts VALUES(?,?,?,?,?,'reserved')",
                            (attempt_id, policy.scope, policy.start, now, policy.evidence_digest))
            self.db.commit()
            return {"attempt_id": attempt_id, "scope": policy.scope, "remaining": cap-used-1,
                    "window_end": policy.end, "max_charge_microusd": 0}
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def record_outcome(self, attempt_id: str, outcome: str) -> None:
        if not _id(attempt_id) or outcome not in ("success", "failed", "unknown"):
            raise QuotaDenied("invalid attempt or outcome")
        self._begin()
        try:
            row = self.db.execute("SELECT outcome FROM provider_quota_attempts WHERE attempt_id=?",
                                  (attempt_id,)).fetchone()
            if not row or row[0] not in ("reserved", outcome):
                raise QuotaDenied("unknown attempt or conflicting terminal outcome")
            if row[0] == "reserved":
                self.db.execute("UPDATE provider_quota_attempts SET outcome=? WHERE attempt_id=?",
                                (outcome, attempt_id))
            self.db.commit()
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise
