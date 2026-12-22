"""Bounded, persistent observation jobs for a single authenticated gateway principal.

This module does not execute arbitrary commands. The caller supplies the existing
Arc observation executor, which validates registry identity and permission.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid


class ObservationJobs:
    def __init__(self, directory: Path, executor, session_file: Path):
        self.directory = directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
            raise ValueError("job directory must be private and owner-controlled")
        self.path = directory / "jobs.sqlite3"
        if self.path.is_symlink():
            raise ValueError("job database cannot be a symlink")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            if os.fstat(fd).st_uid != os.getuid() or os.fstat(fd).st_mode & 0o077:
                raise ValueError("job database must be private")
        finally:
            os.close(fd)
        self.executor = executor
        self.session_file = session_file
        self.lock = threading.Lock()
        self.worker = None
        self.closing = threading.Event()
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, capability TEXT NOT NULL, state TEXT NOT NULL,
                created REAL NOT NULL, updated REAL NOT NULL, result TEXT)""")
            # Lifecycle metadata is committed atomically with the job transition.
            # No command output, credentials or request bodies enter this feed.
            db.executescript("""
                CREATE TABLE IF NOT EXISTS event_feed (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL, capability TEXT NOT NULL,
                    state TEXT NOT NULL, recorded REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS feed_identity (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS nr_job_insert AFTER INSERT ON jobs
                BEGIN
                    INSERT INTO event_feed(job_id, capability, state, recorded)
                    VALUES (NEW.id, NEW.capability, NEW.state, NEW.updated);
                    DELETE FROM event_feed WHERE seq <=
                        (SELECT max(seq)-512 FROM event_feed);
                END;
                CREATE TRIGGER IF NOT EXISTS nr_job_transition AFTER UPDATE OF state ON jobs
                WHEN OLD.state <> NEW.state
                BEGIN
                    INSERT INTO event_feed(job_id, capability, state, recorded)
                    VALUES (NEW.id, NEW.capability, NEW.state, NEW.updated);
                    DELETE FROM event_feed WHERE seq <=
                        (SELECT max(seq)-512 FROM event_feed);
                END;
            """)
            # Keep the queue schema forward-compatible with installations created by
            # earlier ARC revisions. These fields make failures inspectable without
            # ever persisting command output, credentials, or request bodies.
            columns = {row[1] for row in db.execute("PRAGMA table_info(jobs)")}
            if "last_error" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN last_error TEXT")
            if "attempts" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
            db.execute("INSERT OR IGNORE INTO feed_identity VALUES (1, ?)", (str(uuid.uuid4()),))
            # A previous process may have executed the request before it stopped.
            # Never silently replay work after a restart.
            db.execute("UPDATE jobs SET state='interrupted', updated=?, last_error=? "
                       "WHERE state IN ('queued','running')",
                       (time.time(), "Interrupted during gateway restart"))

    def connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def submit(self, capability: str, request_id: str) -> dict:
        if self.closing.is_set():
            raise ValueError("worker is closing")
        ident = str(uuid.UUID(request_id))
        with self.lock, self.connect() as db:
            old = db.execute("SELECT capability FROM jobs WHERE id=?", (ident,)).fetchone()
            if old:
                if old[0] != capability:
                    raise ValueError("request ID already bound to another capability")
            else:
                if db.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','running')").fetchone()[0] >= 8:
                    raise ValueError("queue full")
                now = time.time()
                db.execute("DELETE FROM jobs WHERE updated < ? AND state NOT IN ('queued','running')", (now - 86400,))
                if db.execute("SELECT count(*) FROM jobs").fetchone()[0] >= 256:
                    raise ValueError("job retention limit reached")
                db.execute("INSERT INTO jobs(id, capability, state, created, updated, result) "
                           "VALUES (?, ?, 'queued', ?, ?, NULL)", (ident, capability, now, now))
        self.start_worker()
        return self.get(ident)

    def start_worker(self):
        with self.lock:
            if self.closing.is_set():
                return
            if self.worker is None or not self.worker.is_alive():
                self.worker = threading.Thread(target=self.run, daemon=True, name="netrunner-observations")
                self.worker.start()

    def run(self):
        while not self.closing.is_set():
            with self.lock, self.connect() as db:
                row = db.execute("SELECT id, capability FROM jobs WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
                if not row:
                    self.worker = None
                    return
                ident, capability = row
                db.execute("UPDATE jobs SET state='running', updated=? WHERE id=?", (time.time(), ident))
            try:
                result = self.executor(capability, self.session_file)
                if (not isinstance(result, dict) or result.get("schema") != "arc.result/v1"
                        or result.get("ok") is not True or result.get("command_id") != capability
                        or not result.get("request_id")):
                    raise ValueError("missing receipt")
                payload = json.dumps(result, ensure_ascii=True)
                if len(payload) > 128 * 1024:
                    raise ValueError("result too large")
                state = "succeeded"
            except Exception as error:
                # Preserve only a stable exception class. This gives the supervisor
                # something actionable while preventing paths, credentials, or model
                # output from entering the durable queue.
                payload, state = json.dumps({
                    "schema": "arc.result/v1", "ok": False,
                    "request_id": ident, "command_id": capability,
                    "error": type(error).__name__,
                }, ensure_ascii=True), "failed"
            with self.lock, self.connect() as db:
                db.execute("UPDATE jobs SET state=?, updated=?, result=?, attempts=attempts+1, last_error=? WHERE id=?",
                           (state, time.time(), payload,
                            None if state == "succeeded" else json.loads(payload).get("error"), ident))

    def get(self, ident: str) -> dict:
        ident = str(uuid.UUID(ident))
        with self.connect() as db:
            row = db.execute("SELECT id, capability, state, created, updated, result, attempts, last_error "
                             "FROM jobs WHERE id=?", (ident,)).fetchone()
        if not row:
            raise KeyError(ident)
        return dict(id=row[0], capability=row[1], state=row[2], created=row[3], updated=row[4],
                    result=json.loads(row[5]) if row[5] else None, attempts=row[6], last_error=row[7])

    def recent(self) -> list[dict]:
        # Return metadata only; full observation results require the individual job ID.
        with self.connect() as db:
            rows = db.execute("SELECT id, capability, state, created, updated, attempts, last_error "
                              "FROM jobs ORDER BY updated DESC LIMIT 50").fetchall()
        return [dict(id=row[0], capability=row[1], state=row[2], created=row[3], updated=row[4],
                     attempts=row[5], last_error=row[6]) for row in rows]

    def health(self) -> dict:
        """Return bounded supervisor telemetry for the persistent worker."""
        with self.lock, self.connect() as db:
            counts = {row[0]: row[1] for row in db.execute(
                "SELECT state, count(*) FROM jobs GROUP BY state").fetchall()}
            latest = db.execute("SELECT updated FROM jobs ORDER BY updated DESC LIMIT 1").fetchone()
        worker = self.worker
        return {
            "worker_alive": bool(worker and worker.is_alive()),
            "closing": self.closing.is_set(),
            "counts": counts,
            "queue_depth": counts.get("queued", 0),
            "running": counts.get("running", 0),
            "last_job_update": latest[0] if latest else None,
        }

    def events(self, after: int) -> dict:
        if type(after) is not int or not 0 <= after <= 2**63 - 1:
            raise ValueError("invalid event cursor")
        with self.connect() as db:
            db.execute("BEGIN")
            identity = db.execute("SELECT id FROM feed_identity WHERE singleton=1").fetchone()[0]
            minimum, maximum = db.execute("SELECT min(seq), max(seq) FROM event_feed").fetchone()
            minimum, maximum = minimum or 0, maximum or 0
            reset = after > maximum or (minimum > 0 and after < minimum - 1)
            cursor = minimum - 1 if reset and minimum else (0 if reset else after)
            rows = db.execute(
                "SELECT seq, job_id, capability, state, recorded FROM event_feed WHERE seq>? ORDER BY seq LIMIT 65",
                (cursor,)).fetchall()
        result = [dict(seq=r[0], job_id=r[1], capability=r[2], state=r[3], recorded=r[4]) for r in rows[:64]]
        return dict(feed_id=identity, reset=reset, more=len(rows) > 64,
                    next_cursor=result[-1]["seq"] if result else cursor, events=result)

    def cancel(self, ident: str) -> dict:
        ident = str(uuid.UUID(ident))
        with self.lock, self.connect() as db:
            # Running observations are not interrupted; their existing timeout remains in force.
            db.execute("UPDATE jobs SET state='cancelled', updated=? WHERE id=? AND state='queued'", (time.time(), ident))
        return self.get(ident)

    def close(self):
        self.closing.set()
        with self.lock:
            worker = self.worker
        if worker:
            worker.join(timeout=25)
