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
            # A previous process may have executed the request before it stopped.
            # Never silently replay work after a restart.
            db.execute("UPDATE jobs SET state='interrupted', updated=? WHERE state IN ('queued','running')", (time.time(),))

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
                db.execute("INSERT INTO jobs VALUES (?, ?, 'queued', ?, ?, NULL)", (ident, capability, now, now))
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
            except Exception:
                payload, state = None, "failed"
            with self.lock, self.connect() as db:
                db.execute("UPDATE jobs SET state=?, updated=?, result=? WHERE id=?", (state, time.time(), payload, ident))

    def get(self, ident: str) -> dict:
        ident = str(uuid.UUID(ident))
        with self.connect() as db:
            row = db.execute("SELECT id, capability, state, created, updated, result FROM jobs WHERE id=?", (ident,)).fetchone()
        if not row:
            raise KeyError(ident)
        return dict(id=row[0], capability=row[1], state=row[2], created=row[3], updated=row[4],
                    result=json.loads(row[5]) if row[5] else None)

    def recent(self) -> list[dict]:
        # Return metadata only; full observation results require the individual job ID.
        with self.connect() as db:
            rows = db.execute("SELECT id, capability, state, created, updated FROM jobs ORDER BY updated DESC LIMIT 50").fetchall()
        return [dict(id=row[0], capability=row[1], state=row[2], created=row[3], updated=row[4]) for row in rows]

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
