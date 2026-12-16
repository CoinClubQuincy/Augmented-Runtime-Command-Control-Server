from __future__ import annotations

"""ARC Library v3: append-only, bitemporal operational memory.

External observations are assertions, never canonical truth.  The SQLite tables named
``entities`` and ``security_subjects`` are rebuildable current-state projections; ``events``
and ``assertions`` are the immutable record.  All writes pass through ``mutate`` so they have
an idempotency key, request hash, expected revision, scoped lock/fencing token, intent event,
atomic projection update, and signed receipt.
"""

import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from .privfile import read_private_bytes


SCHEMA = "arc.registry/v3"
PREFIXES = {
    "objective": "OBJ-", "operation": "OP-", "capability": "CAP-",
    "interface": "IF-", "recipe": "REC-", "pack": "PACK-",
    "implementation": "IMP-", "version": "VER-", "artifact": "ART-",
    "knowledge": "KN-", "qualification": "QUAL-", "evidence": "EV-",
    "relation": "REL-", "environment": "ENV-", "policy": "POL-",
    "decision": "DEC-", "security": "SEC-", "exception": "EXC-",
    "revocation": "REV-",
}
ASSERTION_KINDS = {"fact", "policy", "recommendation", "claim"}
EPISTEMIC_STATES = {
    "unknown", "unknowable", "contradictory", "insufficient_evidence",
    "investigation_required", "supported", "refuted", "expired", "revoked",
}
SECURITY_STATES = (
    "unknown", "awaiting_audit", "statically_inspected", "sandbox_observed",
    "security_qualified", "conditionally_trusted", "production_observed",
    "security_degraded", "suspected", "quarantined", "revoked", "prohibited",
)
SECURITY_RANK = {name: i for i, name in enumerate(SECURITY_STATES)}
ELIGIBLE_SECURITY = {"security_qualified", "conditionally_trusted", "production_observed"}
VOLATILITY_HALF_LIFE_DAYS = {
    "live": 1, "release": 30, "compatibility": 90, "maintainer": 180,
    "standard": 365,
}
STORAGE_BUDGET = {
    "source": 250_000_000_000, "oci": 220_000_000_000,
    "packages": 150_000_000_000, "knowledge": 100_000_000_000,
    "runtimes": 80_000_000_000, "fixtures": 60_000_000_000,
    "domain": 60_000_000_000, "indexes": 30_000_000_000,
    "qualification": 50_000_000_000,
}
TOTAL_STORAGE_BUDGET = 1_000_000_000_000


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value: Any) -> str:
    raw = value if isinstance(value, bytes) else canonical(value).encode()
    return hashlib.sha256(raw).hexdigest()


def _parse_time(value: str | None) -> dt.datetime:
    if not value:
        return dt.datetime.now(dt.timezone.utc)
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)


def effective_confidence(base: float, observed_at: str, volatility: str = "standard",
                         at: str | None = None, half_life_days: float | None = None) -> float:
    """Decay current applicability; the fact that an observation occurred never decays."""
    half_life = half_life_days or VOLATILITY_HALF_LIFE_DAYS.get(volatility, 365)
    age = max(0.0, (_parse_time(at) - _parse_time(observed_at)).total_seconds() / 86400)
    return max(0.0, min(1.0, float(base) * math.pow(2.0, -age / half_life)))


@dataclass(frozen=True)
class MutationContext:
    idempotency_key: str
    request_hash: str
    expected_revision: int
    lock_scope: str
    actor: str = "unknown"

    def validate(self) -> None:
        if not self.idempotency_key or len(self.idempotency_key) > 200:
            raise ValueError("a bounded idempotency key is required")
        if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", self.request_hash):
            raise ValueError("request_hash must be a SHA-256 digest")
        if self.expected_revision < 0:
            raise ValueError("expected_revision must be non-negative")
        if not self.lock_scope:
            raise ValueError("a scoped lock is required")

    @classmethod
    def for_payload(cls, key: str, revision: int, scope: str, actor: str,
                    operation: str, payload: Any) -> "MutationContext":
        return cls(key, "sha256:" + digest({"operation": operation, "payload": payload}),
                   revision, scope, actor)


class RevisionConflict(RuntimeError):
    pass


class IdempotencyConflict(RuntimeError):
    pass


class LibrarySigningKeyError(RuntimeError):
    """The library cannot sign without its protected trust anchor.

    A missing or unreadable key is an integrity failure, never an invitation to
    manufacture a deterministic substitute. A path-derived fallback would make
    signatures forgeable by anyone who knows the path.
    """


class LibraryStore:
    def __init__(self, path: str | None = None, keys: Any = None):
        """`keys`: a KeyService holding the signing key. The default store uses the host's ARC Key
        Service when one is initialized; stores opened on an explicit path use their own key file."""
        if keys is None and path is None:
            from .broker import host_keys
            keys = host_keys("library")
        self._keys = keys
        configured = path or os.environ.get("ARC_LIBRARY_STATE")
        self.path = Path(configured or "/srv/home-cloud/arc/library/library.sqlite3")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=20)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self._migrate()
        try:
            self._key = self._signing_key()
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "LibraryStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _migrate(self) -> None:
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        INSERT OR IGNORE INTO metadata VALUES('schema','arc.registry/v3');
        INSERT OR IGNORE INTO metadata VALUES('revision','0');
        CREATE TABLE IF NOT EXISTS events(
          seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,kind TEXT NOT NULL,
          entity_id TEXT,valid_from TEXT NOT NULL,valid_to TEXT,transaction_time TEXT NOT NULL,
          actor TEXT NOT NULL,request_hash TEXT NOT NULL,idempotency_key TEXT NOT NULL,
          lock_scope TEXT NOT NULL,fencing_token INTEGER NOT NULL,revision INTEGER NOT NULL,
          payload_json TEXT NOT NULL,previous_hash TEXT,event_hash TEXT UNIQUE NOT NULL,
          signature TEXT NOT NULL,signature_algorithm TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS idempotency(
          idempotency_key TEXT PRIMARY KEY,request_hash TEXT NOT NULL,operation TEXT NOT NULL,
          result_json TEXT NOT NULL,revision INTEGER NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS locks(
          scope TEXT PRIMARY KEY,fencing_token INTEGER NOT NULL,request_hash TEXT NOT NULL,
          actor TEXT NOT NULL,revision INTEGER NOT NULL,updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS entities(
          id TEXT PRIMARY KEY,entity_type TEXT NOT NULL,schema_version TEXT NOT NULL,
          payload_json TEXT NOT NULL,lifecycle TEXT NOT NULL DEFAULT 'active',
          revision INTEGER NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS entity_type_idx ON entities(entity_type,lifecycle);
        CREATE TABLE IF NOT EXISTS assertions(
          id TEXT PRIMARY KEY,subject_id TEXT NOT NULL,predicate TEXT NOT NULL,object_json TEXT NOT NULL,
          assertion_kind TEXT NOT NULL,source_id TEXT NOT NULL,source_type TEXT NOT NULL,
          acquisition_method TEXT NOT NULL,retrieval_receipt TEXT,actor TEXT NOT NULL,authority TEXT,
          valid_from TEXT NOT NULL,valid_to TEXT,transaction_time TEXT NOT NULL,evidence_json TEXT NOT NULL,
          content_digest TEXT NOT NULL,base_confidence REAL NOT NULL,volatility TEXT NOT NULL,
          jurisdiction TEXT,scope_json TEXT NOT NULL,expires_at TEXT,reassessment_policy TEXT,
          verification_state TEXT NOT NULL,supersedes TEXT,revokes TEXT,schema_version TEXT NOT NULL,
          signature TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS assertion_subject_idx ON assertions(subject_id,predicate,transaction_time);
        CREATE TABLE IF NOT EXISTS assertion_links(
          from_id TEXT NOT NULL,to_id TEXT NOT NULL,kind TEXT NOT NULL,revision INTEGER NOT NULL,
          PRIMARY KEY(from_id,to_id,kind));
        CREATE TABLE IF NOT EXISTS relations(
          id TEXT PRIMARY KEY,from_id TEXT NOT NULL,to_id TEXT NOT NULL,relation_type TEXT NOT NULL,
          constraints_json TEXT NOT NULL,evidence_json TEXT NOT NULL,confidence REAL NOT NULL,
          valid_from TEXT NOT NULL,valid_to TEXT,transaction_time TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS relation_graph_idx ON relations(from_id,to_id,relation_type);
        CREATE TABLE IF NOT EXISTS decision_traces(
          id TEXT PRIMARY KEY,objective_id TEXT NOT NULL,trace_json TEXT NOT NULL,
          registry_fingerprint TEXT NOT NULL,signature TEXT NOT NULL,created_at TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS security_subjects(
          id TEXT PRIMARY KEY,artifact_digest TEXT NOT NULL,implementation_id TEXT,version_id TEXT,
          dependency_digest TEXT NOT NULL,provenance_digest TEXT,adapter_id TEXT,recipe_id TEXT,
          environment_id TEXT,profile TEXT NOT NULL,state TEXT NOT NULL,audit_tier INTEGER NOT NULL DEFAULT 0,
          findings_json TEXT NOT NULL,evidence_json TEXT NOT NULL,last_assessed_at TEXT,
          revision INTEGER NOT NULL,UNIQUE(artifact_digest,dependency_digest,environment_id,profile));
        CREATE TABLE IF NOT EXISTS audit_queue(
          security_id TEXT PRIMARY KEY,reason TEXT NOT NULL,priority INTEGER NOT NULL,
          state TEXT NOT NULL,queued_at TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS qualifications(
          id TEXT PRIMARY KEY,subject_id TEXT NOT NULL,environment_id TEXT NOT NULL,
          evidence_json TEXT NOT NULL,acceptance_json TEXT NOT NULL,rollback_tested INTEGER NOT NULL,
          status TEXT NOT NULL,valid_until TEXT,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS learning(
          id TEXT PRIMARY KEY,decision_id TEXT,implementation_id TEXT,environment_id TEXT,
          kind TEXT NOT NULL,outcome_json TEXT NOT NULL,evidence_json TEXT NOT NULL,
          occurred_at TEXT NOT NULL,recorded_at TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS work_orders(
          id TEXT PRIMARY KEY,kind TEXT NOT NULL,subject_id TEXT,status TEXT NOT NULL,
          rationale_json TEXT NOT NULL,created_at TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS deletion_requests(
          id TEXT PRIMARY KEY,subject_id TEXT NOT NULL,mode TEXT NOT NULL,status TEXT NOT NULL,
          legal_hold INTEGER NOT NULL,evidence_json TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS acquisition_sources(
          id TEXT PRIMARY KEY,payload_json TEXT NOT NULL,enabled INTEGER NOT NULL,
          last_polled_at TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS acquisition_jobs(
          id TEXT PRIMARY KEY,source_id TEXT NOT NULL,url TEXT NOT NULL,expected_digest TEXT,
          category TEXT NOT NULL,max_bytes INTEGER NOT NULL,media_type TEXT,license TEXT NOT NULL,
          state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,not_before TEXT,
          artifact_id TEXT,content_digest TEXT,bytes INTEGER,disposition TEXT,error TEXT,
          created_at TEXT NOT NULL,updated_at TEXT NOT NULL,revision INTEGER NOT NULL,
          UNIQUE(source_id,url,expected_digest));
        CREATE INDEX IF NOT EXISTS acquisition_job_state_idx ON acquisition_jobs(state,not_before,created_at);
        CREATE TABLE IF NOT EXISTS acquisition_receipts(
          id TEXT PRIMARY KEY,job_id TEXT NOT NULL,state TEXT NOT NULL,receipt_json TEXT NOT NULL,
          created_at TEXT NOT NULL,revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS acquisition_discoveries(
          id TEXT PRIMARY KEY,source_id TEXT NOT NULL,item_key TEXT NOT NULL,url TEXT,
          state TEXT NOT NULL,risk_json TEXT NOT NULL,metadata_json TEXT NOT NULL,
          discovered_at TEXT NOT NULL,revision INTEGER NOT NULL,UNIQUE(source_id,item_key));
        CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'events are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'events are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS assertions_no_update BEFORE UPDATE ON assertions BEGIN SELECT RAISE(ABORT,'assertions are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS assertions_no_delete BEFORE DELETE ON assertions BEGIN SELECT RAISE(ABORT,'assertions are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS acquisition_receipts_no_update BEFORE UPDATE ON acquisition_receipts BEGIN SELECT RAISE(ABORT,'acquisition receipts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS acquisition_receipts_no_delete BEFORE DELETE ON acquisition_receipts BEGIN SELECT RAISE(ABORT,'acquisition receipts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS acquisition_discoveries_no_update BEFORE UPDATE ON acquisition_discoveries BEGIN SELECT RAISE(ABORT,'acquisition discoveries are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS acquisition_discoveries_no_delete BEFORE DELETE ON acquisition_discoveries BEGIN SELECT RAISE(ABORT,'acquisition discoveries are immutable'); END;
        """)
        self.db.commit()

    def _signing_key(self) -> bytes:
        if os.environ.get("ARC_LIBRARY_SIGNING_KEY"):
            raise LibrarySigningKeyError(
                "ARC_LIBRARY_SIGNING_KEY is not read: secrets do not belong in environment variables. "
                "Store the key with `arc-keys put library-signing-key` and unset the variable; "
                "refusing unsigned or fallback-signed writes"
            )
        path = self.path.with_suffix(".signing-key")
        if self._keys is not None:
            return self._signing_key_from_service(path)
        if path.exists() or path.is_symlink():
            try:
                return read_private_bytes(path, 4096)
            except (OSError, ValueError) as exc:
                raise LibrarySigningKeyError(
                    f"Library signing key is unreadable: {path}; "
                    "refusing unsigned or fallback-signed writes"
                ) from exc
        try:
            key = secrets.token_bytes(32)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
            return key
        except OSError as exc:
            raise LibrarySigningKeyError(
                f"Library signing key cannot be created: {path}; "
                "refusing unsigned or fallback-signed writes"
            ) from exc

    def _signing_key_from_service(self, legacy: Path) -> bytes:
        from .keyservice import KeyServiceError
        name = "library-signing-key"
        try:
            if not any(item["name"] == name for item in self._keys.list()) and legacy.exists():
                # Only when the service has never held this key: a revoked key must not come back.
                # Existing signatures were made with the file key: carry it into the service once.
                # The file is left for the operator to remove after checking the import.
                self._keys.put(name, legacy.read_bytes(), purpose=f"ARC Library signatures (imported from {legacy.name})",
                               actor="process:library")
            return self._keys.get_or_create(name, "ARC Library mutation signatures", actor="process:library")
        except (KeyServiceError, OSError) as exc:
            raise LibrarySigningKeyError(
                f"Library signing key unavailable from the key service ({exc}); "
                "refusing unsigned or fallback-signed writes"
            ) from exc

    @property
    def revision(self) -> int:
        row = self.db.execute("SELECT value FROM metadata WHERE key='revision'").fetchone()
        return int(row[0])

    def _signature(self, value: Any) -> str:
        return "hmac-sha256:" + hmac.new(self._key, canonical(value).encode(), hashlib.sha256).hexdigest()

    def _event(self, connection: sqlite3.Connection, *, kind: str, entity_id: str | None,
               payload: Any, context: MutationContext, fence: int, revision: int,
               valid_from: str | None = None, valid_to: str | None = None) -> dict[str, Any]:
        previous = connection.execute("SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        body = {"event_id": "EV-" + uuid.uuid4().hex, "kind": kind, "entity_id": entity_id,
                "valid_from": valid_from or utcnow(), "valid_to": valid_to,
                "transaction_time": utcnow(), "actor": context.actor,
                "request_hash": context.request_hash, "idempotency_key": context.idempotency_key,
                "lock_scope": context.lock_scope, "fencing_token": fence, "revision": revision,
                "payload": payload, "previous_hash": previous[0] if previous else None}
        event_hash = "sha256:" + digest(body)
        signature = self._signature({**body, "event_hash": event_hash})
        connection.execute("""INSERT INTO events(event_id,kind,entity_id,valid_from,valid_to,
          transaction_time,actor,request_hash,idempotency_key,lock_scope,fencing_token,revision,
          payload_json,previous_hash,event_hash,signature,signature_algorithm)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
          (body["event_id"], kind, entity_id, body["valid_from"], valid_to,
           body["transaction_time"], context.actor, context.request_hash, context.idempotency_key,
           context.lock_scope, fence, revision, canonical(payload), body["previous_hash"], event_hash,
           signature, "hmac-sha256"))
        return {**body, "event_hash": event_hash, "signature": signature}

    def mutate(self, operation: str, context: MutationContext,
               apply: Callable[[sqlite3.Connection, int], Any]) -> dict[str, Any]:
        context.validate()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            prior = self.db.execute("SELECT * FROM idempotency WHERE idempotency_key=?",
                                    (context.idempotency_key,)).fetchone()
            if prior:
                if prior["request_hash"] != context.request_hash or prior["operation"] != operation:
                    raise IdempotencyConflict("idempotency key was used for a different request")
                self.db.rollback()
                replay = json.loads(prior["result_json"])
                replay["idempotent_replay"] = True
                return replay
            current = self.revision
            if context.expected_revision != current:
                raise RevisionConflict(f"expected revision {context.expected_revision}; current is {current}")
            old_lock = self.db.execute("SELECT fencing_token FROM locks WHERE scope=?",
                                       (context.lock_scope,)).fetchone()
            fence = (int(old_lock[0]) if old_lock else 0) + 1
            new_revision = current + 1
            self.db.execute("INSERT OR REPLACE INTO locks VALUES(?,?,?,?,?,?)",
                            (context.lock_scope, fence, context.request_hash, context.actor,
                             new_revision, utcnow()))
            intent = self._event(self.db, kind="mutation.intent", entity_id=None,
                                 payload={"operation": operation}, context=context,
                                 fence=fence, revision=new_revision)
            data = apply(self.db, new_revision)
            receipt_payload = {"operation": operation, "data_digest": "sha256:" + digest(data),
                               "intent_event": intent["event_id"], "compensation": "transaction rollback"}
            receipt = self._event(self.db, kind="mutation.receipt", entity_id=None,
                                  payload=receipt_payload, context=context, fence=fence,
                                  revision=new_revision)
            result = {"schema": "arc.mutation-receipt/v1", "operation": operation,
                      "revision": new_revision, "fencing_token": fence, "data": data,
                      "intent_event": intent["event_id"], "receipt_event": receipt["event_id"],
                      "signature": receipt["signature"], "idempotent_replay": False}
            self.db.execute("UPDATE metadata SET value=? WHERE key='revision'", (str(new_revision),))
            self.db.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                            (context.idempotency_key, context.request_hash, operation,
                             canonical(result), new_revision, utcnow()))
            self.db.commit()
            return result
        except Exception:
            self.db.rollback()
            raise

    @staticmethod
    def validate_id(entity_id: str, entity_type: str) -> None:
        prefix = PREFIXES.get(entity_type)
        if not prefix or not entity_id.startswith(prefix) or not re.fullmatch(r"[A-Z]+-[A-Za-z0-9._:-]+", entity_id):
            raise ValueError(f"{entity_type} id must use immutable prefix {prefix or '(unknown)'}")

    def put_entity(self, entity_id: str, entity_type: str, payload: dict[str, Any],
                   context: MutationContext, lifecycle: str = "active") -> dict[str, Any]:
        self.validate_id(entity_id, entity_type)
        if entity_type == "artifact" and not re.fullmatch(r"sha256:[0-9a-f]{64}", str(payload.get("content_digest", ""))):
            raise ValueError("artifact payload requires SHA-256 content identity")
        if entity_type == "environment" and not payload.get("snapshot_digest"):
            raise ValueError("environment requires an immutable snapshot_digest")
        if entity_type == "recipe":
            steps = {str(x.get("id")) for x in payload.get("steps", []) if isinstance(x, dict) and x.get("id")}
            edges = [(str(x[0]), str(x[1])) for x in payload.get("edges", []) if isinstance(x, list) and len(x) == 2]
            if any(a not in steps or b not in steps for a, b in edges):
                raise ValueError("recipe edge references an unknown step")
            graph = {x: [] for x in steps}
            for a, b in edges: graph[a].append(b)
            visiting, visited = set(), set()
            def visit(node: str) -> None:
                if node in visiting: raise ValueError("recipe must be an acyclic DAG")
                if node in visited: return
                visiting.add(node)
                for child in graph[node]: visit(child)
                visiting.remove(node); visited.add(node)
            for step in graph: visit(step)
        if entity_type == "pack" and payload.get("profile", "minimal") not in {"minimal", "offline", "full", "restricted"}:
            raise ValueError("pack profile must be minimal, offline, full, or restricted")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            at = utcnow()
            old = db.execute("SELECT created_at,payload_json FROM entities WHERE id=?", (entity_id,)).fetchone()
            if old and entity_type in {"environment", "version", "artifact"}:
                raise ValueError(f"{entity_type} identities are immutable; issue a new ARC id")
            db.execute("""INSERT OR REPLACE INTO entities VALUES(?,?,?,?,?,?,?,?)""",
                       (entity_id, entity_type, SCHEMA, canonical(payload), lifecycle, rev,
                        old[0] if old else at, at))
            self._event(db, kind="entity.materialized", entity_id=entity_id,
                        payload={"entity_type": entity_type, "payload": payload, "lifecycle": lifecycle},
                        context=context, fence=db.execute("SELECT fencing_token FROM locks WHERE scope=?",
                        (context.lock_scope,)).fetchone()[0], revision=rev)
            return {"id": entity_id, "entity_type": entity_type, "lifecycle": lifecycle}
        return self.mutate("entity.put", context, apply)

    def observe(self, *, assertion_id: str, subject_id: str, predicate: str, value: Any,
                source_id: str, source_type: str, acquisition_method: str,
                evidence: list[Any], base_confidence: float, volatility: str,
                context: MutationContext, assertion_kind: str = "claim", actor: str | None = None,
                authority: str | None = None, valid_from: str | None = None,
                valid_to: str | None = None, expires_at: str | None = None,
                jurisdiction: str | None = None, scope: Any = None,
                retrieval_receipt: str | None = None, verification_state: str = "unknown",
                supersedes: str | None = None, revokes: str | None = None) -> dict[str, Any]:
        if assertion_kind not in ASSERTION_KINDS:
            raise ValueError(f"unknown assertion kind: {assertion_kind}")
        if verification_state not in EPISTEMIC_STATES:
            raise ValueError(f"unknown epistemic state: {verification_state}")
        if not 0 <= base_confidence <= 1:
            raise ValueError("base confidence must be between zero and one")
        valid_from = valid_from or utcnow()
        document = {"subject_id": subject_id, "predicate": predicate, "value": value,
                    "source_id": source_id, "source_type": source_type,
                    "acquisition_method": acquisition_method, "evidence": evidence,
                    "valid_from": valid_from, "valid_to": valid_to}
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            transaction_time = utcnow()
            sig = self._signature(document)
            db.execute("""INSERT INTO assertions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (assertion_id, subject_id, predicate, canonical(value), assertion_kind, source_id,
               source_type, acquisition_method, retrieval_receipt, actor or context.actor, authority,
               valid_from, valid_to, transaction_time, canonical(evidence), "sha256:" + digest(document),
               base_confidence, volatility, jurisdiction, canonical(scope or {}), expires_at,
               "refresh before consequential use", verification_state, supersedes, revokes,
               SCHEMA, sig, rev))
            for target, kind in ((supersedes, "supersedes"), (revokes, "revokes")):
                if target:
                    db.execute("INSERT INTO assertion_links VALUES(?,?,?,?)",
                               (assertion_id, target, kind, rev))
            fence = db.execute("SELECT fencing_token FROM locks WHERE scope=?",
                               (context.lock_scope,)).fetchone()[0]
            self._event(db, kind="assertion.observed", entity_id=subject_id, payload=document,
                        context=context, fence=fence, revision=rev, valid_from=valid_from,
                        valid_to=valid_to)
            return {"assertion_id": assertion_id, "subject_id": subject_id,
                    "verification_state": verification_state, "content_digest": "sha256:" + digest(document)}
        return self.mutate("assertion.observe", context, apply)

    def link_assertions(self, from_id: str, to_id: str, kind: str,
                        context: MutationContext) -> dict[str, Any]:
        if kind not in {"corroborates", "contradicts", "supersedes", "revokes"}:
            raise ValueError("invalid assertion link")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            for aid in (from_id, to_id):
                if not db.execute("SELECT 1 FROM assertions WHERE id=?", (aid,)).fetchone():
                    raise ValueError(f"unknown assertion: {aid}")
            db.execute("INSERT OR REPLACE INTO assertion_links VALUES(?,?,?,?)",
                       (from_id, to_id, kind, rev))
            return {"from": from_id, "to": to_id, "kind": kind}
        return self.mutate(f"assertion.{kind}", context, apply)

    def assertions(self, subject_id: str | None = None, *, valid_at: str | None = None,
                   known_at: str | None = None, include_expired: bool = True) -> list[dict[str, Any]]:
        valid = valid_at or utcnow(); known = known_at or utcnow()
        sql = "SELECT * FROM assertions WHERE transaction_time<=? AND valid_from<=? AND (valid_to IS NULL OR valid_to>?)"
        values: list[Any] = [known, valid, valid]
        if subject_id:
            sql += " AND subject_id=?"; values.append(subject_id)
        rows = self.db.execute(sql + " ORDER BY transaction_time,id", values).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["object"] = json.loads(item.pop("object_json")); item["evidence"] = json.loads(item.pop("evidence_json"))
            item["scope"] = json.loads(item.pop("scope_json"))
            item["effective_confidence"] = effective_confidence(
                item["base_confidence"], item["transaction_time"], item["volatility"], known)
            if include_expired or not item.get("expires_at") or item["expires_at"] > known:
                out.append(item)
        return out

    def add_relation(self, relation_id: str, from_id: str, to_id: str, relation_type: str,
                     context: MutationContext, constraints: Any = None, evidence: Any = None,
                     confidence: float = 1.0, valid_from: str | None = None) -> dict[str, Any]:
        self.validate_id(relation_id, "relation")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            for entity_id in (from_id, to_id):
                known = (db.execute("SELECT 1 FROM entities WHERE id=?", (entity_id,)).fetchone() or
                         db.execute("SELECT 1 FROM security_subjects WHERE id=?", (entity_id,)).fetchone())
                if not known:
                    raise ValueError(f"unknown entity: {entity_id}")
            db.execute("INSERT INTO relations VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (relation_id, from_id, to_id, relation_type, canonical(constraints or {}),
                        canonical(evidence or []), confidence, valid_from or utcnow(), None,
                        utcnow(), rev))
            return {"id": relation_id, "from": from_id, "to": to_id, "type": relation_type}
        return self.mutate("relation.add", context, apply)

    def entity(self, entity_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM entities WHERE id=?", (entity_id,)).fetchone()
        if not row: return None
        result = dict(row); result["payload"] = json.loads(result.pop("payload_json")); return result

    def search(self, entity_type: str | None = None, query: str = "") -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM entities WHERE (? IS NULL OR entity_type=?) ORDER BY id",
                               (entity_type, entity_type)).fetchall()
        needle = query.lower()
        out = []
        for row in rows:
            item = dict(row); item["payload"] = json.loads(item.pop("payload_json"))
            if not needle or needle in canonical(item).lower(): out.append(item)
        return out[:500]

    def history(self, entity_id: str, known_at: str | None = None) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM events WHERE entity_id=? AND transaction_time<=? ORDER BY seq",
                               (entity_id, known_at or utcnow())).fetchall()
        out = []
        for row in rows:
            item = dict(row); item["payload"] = json.loads(item.pop("payload_json")); out.append(item)
        return out

    def intake_security(self, security_id: str, artifact_digest: str, dependency_digest: str,
                        context: MutationContext, *, implementation_id: str | None = None,
                        version_id: str | None = None, environment_id: str | None = None,
                        profile: str = "minimal", provenance_digest: str | None = None,
                        adapter_id: str | None = None, recipe_id: str | None = None) -> dict[str, Any]:
        self.validate_id(security_id, "security")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_digest):
            raise ValueError("artifact content identity must be sha256:<digest>")
        subject = {"artifact_digest": artifact_digest, "dependency_digest": dependency_digest,
                   "implementation_id": implementation_id, "version_id": version_id,
                   "environment_id": environment_id, "profile": profile}
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            db.execute("""INSERT INTO security_subjects VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (security_id, artifact_digest, implementation_id, version_id, dependency_digest,
               provenance_digest, adapter_id, recipe_id, environment_id, profile, "awaiting_audit", 0,
               "[]", "[]", None, rev))
            db.execute("INSERT INTO audit_queue VALUES(?,?,?,?,?,?)",
                       (security_id, "every executable/update is untrusted", 50, "queued", utcnow(), rev))
            return {"security_id": security_id, "state": "awaiting_audit", "queued": True,
                    "scope": subject}
        return self.mutate("security.intake", context, apply)

    def assess_security(self, security_id: str, tier: int, evidence: list[Any], findings: list[Any],
                        context: MutationContext) -> dict[str, Any]:
        if tier not in range(0, 6): raise ValueError("audit tier must be 0 through 5")
        if not evidence or not all(isinstance(item, dict) for item in evidence):
            raise ValueError("audit evidence must contain structured records")
        required_kinds = {2: "static-analysis", 3: "sandbox-observation",
                          4: "adversarial-analysis", 5: "runtime-observation"}
        required = required_kinds.get(tier)
        if required and not any(item.get("kind") == required for item in evidence):
            raise ValueError(f"tier {tier} requires {required} evidence")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            row = db.execute("SELECT * FROM security_subjects WHERE id=?", (security_id,)).fetchone()
            if not row: raise ValueError(f"unknown security subject: {security_id}")
            at = utcnow()
            prior_evidence = json.loads(row["evidence_json"])
            prior_findings = json.loads(row["findings_json"])
            normalized_findings = []
            for finding in prior_findings:
                item = dict(finding) if isinstance(finding, dict) else {"kind": "legacy-finding", "detail": str(finding)}
                item.setdefault("status", "open")
                normalized_findings.append(item)
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                item = {**finding, "tier": tier, "observed_at": at}
                item.setdefault("status", "open")
                resolves = item.get("resolves_kind")
                if resolves:
                    for prior in normalized_findings:
                        if prior.get("kind") == resolves and prior.get("status", "open") == "open":
                            prior["status"] = "resolved"
                            prior["resolved_at"] = at
                            prior["resolved_by"] = item.get("evidence_digest", "deterministic reassessment")
                normalized_findings.append(item)
            blocker = any(str(f.get("severity", "")).lower() in {"critical", "blocker"}
                          and f.get("status", "open") == "open" for f in normalized_findings)
            if blocker:
                state = "quarantined"
            elif row["state"] in {"suspected", "quarantined", "revoked", "prohibited"}:
                state = row["state"]
            else:
                state = "sandbox_observed" if tier >= 3 else "statically_inspected"
            evidence_record = {"tier": tier, "observed_at": at, "evidence": evidence,
                               "evidence_digest": "sha256:" + digest(evidence)}
            db.execute("UPDATE security_subjects SET state=?,audit_tier=?,findings_json=?,evidence_json=?,last_assessed_at=?,revision=? WHERE id=?",
                       (state, max(tier, row["audit_tier"]), canonical(normalized_findings),
                        canonical(prior_evidence + [evidence_record]), at, rev, security_id))
            db.execute("UPDATE audit_queue SET state=?,revision=? WHERE security_id=?",
                       ("blocked" if blocker else ("assessed" if tier >= 5 else "needs_deeper_audit"), rev, security_id))
            return {"security_id": security_id, "state": state, "tier": tier, "blocking": blocker,
                    "evidence_digest": evidence_record["evidence_digest"],
                    "open_findings": sum(1 for f in normalized_findings if f.get("status", "open") == "open")}
        return self.mutate(f"security.tier{tier}", context, apply)

    def promote_security(self, security_id: str, target: str, context: MutationContext,
                         authority: str | None = None, rollback: Any = None,
                         health_check: Any = None) -> dict[str, Any]:
        target_map = {"vaulted": (1, "statically_inspected"), "inspected": (2, "statically_inspected"),
                      "qualified": (3, "security_qualified"), "ready": (3, "security_qualified"),
                      "active": (3, "conditionally_trusted"), "native": (4, "production_observed")}
        if target not in target_map: raise ValueError("unknown promotion target")
        tier, state = target_map[target]
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            row = db.execute("SELECT * FROM security_subjects WHERE id=?", (security_id,)).fetchone()
            if not row: raise ValueError(f"unknown security subject: {security_id}")
            findings = json.loads(row["findings_json"])
            open_blockers = [x for x in findings if isinstance(x, dict)
                             and x.get("status", "open") == "open"
                             and str(x.get("severity", "")).lower() in {"high", "critical", "blocker"}]
            if row["audit_tier"] < tier or open_blockers:
                raise PermissionError(f"{target} gate requires tier {tier} and no open high/blocking finding")
            if target in {"ready", "active", "native"} and (not authority or not rollback or not health_check):
                raise PermissionError(f"{target} requires authority, rollback, and health check")
            if target == "native" and authority != "founder":
                raise PermissionError("native requires founder/designated approval")
            db.execute("UPDATE security_subjects SET state=?,revision=? WHERE id=?", (state, rev, security_id))
            if target in {"qualified", "ready", "active", "native"}:
                db.execute("UPDATE audit_queue SET state='complete',reason=?,revision=? WHERE security_id=?",
                           (f"governed promotion to {target}", rev, security_id))
            return {"security_id": security_id, "promotion": target, "state": state,
                    "audit_tier": row["audit_tier"], "open_blockers": 0}
        return self.mutate("security.promote", context, apply)

    def bind_security(self, security_id: str, implementation_id: str,
                      context: MutationContext, version_id: str | None = None) -> dict[str, Any]:
        """Bind an exact audit subject to a governed implementation without changing its trust state."""
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            row = db.execute("SELECT implementation_id,version_id,state FROM security_subjects WHERE id=?",
                             (security_id,)).fetchone()
            if not row: raise ValueError(f"unknown security subject: {security_id}")
            if not db.execute("SELECT 1 FROM entities WHERE id=? AND entity_type='implementation'",
                              (implementation_id,)).fetchone():
                raise ValueError(f"unknown implementation: {implementation_id}")
            if row["implementation_id"] not in {None, implementation_id}:
                raise ValueError("security subject is already bound to another implementation")
            if version_id and not db.execute("SELECT 1 FROM entities WHERE id=? AND entity_type='version'",
                                             (version_id,)).fetchone():
                raise ValueError(f"unknown version: {version_id}")
            db.execute("UPDATE security_subjects SET implementation_id=?,version_id=COALESCE(?,version_id),revision=? WHERE id=?",
                       (implementation_id, version_id, rev, security_id))
            return {"security_id": security_id, "implementation_id": implementation_id,
                    "version_id": version_id or row["version_id"], "state_unchanged": row["state"]}
        return self.mutate("security.bind", context, apply)

    def revoke(self, security_id: str, context: MutationContext, reason: str) -> dict[str, Any]:
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            if not db.execute("SELECT 1 FROM security_subjects WHERE id=?", (security_id,)).fetchone():
                raise ValueError(f"unknown security subject: {security_id}")
            affected = self.affected_closure(security_id, connection=db)
            for sid in affected:
                db.execute("UPDATE security_subjects SET state='revoked',revision=? WHERE id=?", (rev, sid))
                db.execute("UPDATE audit_queue SET state='complete',reason=?,revision=? WHERE security_id=?",
                           ("closed by exact revocation propagation", rev, sid))
            return {"revoked": security_id, "reason": reason, "affected_closure": affected}
        return self.mutate("security.revoke", context, apply)

    def affected_closure(self, security_id: str, connection: sqlite3.Connection | None = None) -> list[str]:
        db = connection or self.db
        seen, queue = {security_id}, [security_id]
        while queue:
            current = queue.pop(0)
            rows = db.execute("SELECT from_id FROM relations WHERE to_id=? AND relation_type IN ('depends_on','contains','uses')",
                              (current,)).fetchall()
            for row in rows:
                if row[0] not in seen: seen.add(row[0]); queue.append(row[0])
        return sorted(seen)

    def security_posture(self) -> dict[str, Any]:
        rows = self.db.execute("SELECT state,COUNT(*) n FROM security_subjects GROUP BY state").fetchall()
        queue = self.db.execute("SELECT state,COUNT(*) n FROM audit_queue GROUP BY state").fetchall()
        return {"states": {r["state"]: r["n"] for r in rows},
                "audit_queue": {r["state"]: r["n"] for r in queue},
                "eligible": sum(r["n"] for r in rows if r["state"] in ELIGIBLE_SECURITY)}

    def resilience(self, capability_id: str) -> dict[str, Any]:
        relations = self.db.execute("SELECT to_id FROM relations WHERE from_id=? AND relation_type IN ('implemented_by','provided_by')",
                                    (capability_id,)).fetchall()
        implementations = [self.entity(r[0]) for r in relations]
        eligible = []
        for item in implementations:
            if not item: continue
            p = item["payload"]
            subjects = self.db.execute("SELECT state FROM security_subjects WHERE implementation_id=?", (item["id"],)).fetchall()
            if p.get("qualified") and any(s[0] in ELIGIBLE_SECURITY for s in subjects): eligible.append(item)
        domains = {tuple(sorted(x["payload"].get("critical_dependencies", []))) for x in eligible}
        offline = any(x["payload"].get("offline") or x["payload"].get("self_hosted") for x in eligible)
        if not implementations: state = "uncovered"
        elif not eligible: state = "fragile"
        elif len(eligible) == 1: state = "single-source"
        elif len(domains) < 2: state = "redundant"
        elif offline: state = "resilient"
        else: state = "redundant"
        return {"capability_id": capability_id, "state": state,
                "implementations": len(implementations), "eligible": [x["id"] for x in eligible],
                "independent_dependency_closures": len(domains), "offline_path": offline}

    def maturity(self, capability_id: str) -> dict[str, Any]:
        cap = self.entity(capability_id) or {"payload": {}}
        p = cap["payload"]; res = self.resilience(capability_id)
        scores = {"functional_coverage": p.get("functional_coverage", 0),
                  "qualified_implementations": min(100, len(res["eligible"]) * 40),
                  "interface_recipe_coverage": p.get("interface_recipe_coverage", 0),
                  "environment_coverage": p.get("environment_coverage", 0),
                  "security_freshness": p.get("security_freshness", 0),
                  "confidence": p.get("confidence", 0) * 100,
                  "production_evidence": p.get("production_evidence", 0),
                  "offline": 100 if res["offline_path"] else 0,
                  "recovery": p.get("recovery_success", 0),
                  "dependency_independence": min(100, res["independent_dependency_closures"] * 50)}
        score = round(sum(float(v) for v in scores.values()) / len(scores))
        band = "unknown" if score < 20 else "emerging" if score < 40 else "capable" if score < 60 else "robust" if score < 80 else "excellent"
        excellence = res["state"] == "resilient" and p.get("security_freshness", 0) >= 80 and p.get("rollback_tested") and res["offline_path"]
        if band == "excellent" and not excellence: band = "robust"
        return {"capability_id": capability_id, "score": score, "band": band,
                "components": scores, "resilience": res["state"], "excellent_gates_met": bool(excellence)}

    def entropy(self) -> dict[str, Any]:
        now = utcnow()
        duplicates = self.db.execute("SELECT entity_type,json_extract(payload_json,'$.content_digest') d,COUNT(*) n FROM entities WHERE d IS NOT NULL GROUP BY entity_type,d HAVING n>1").fetchall()
        stale = sum(1 for a in self.assertions() if a["effective_confidence"] < .25)
        conflicts = self.db.execute("SELECT COUNT(*) FROM assertion_links WHERE kind='contradicts'").fetchone()[0]
        orphaned = self.db.execute("""SELECT COUNT(*) FROM entities e WHERE e.entity_type NOT IN ('objective','knowledge') AND NOT EXISTS(SELECT 1 FROM relations r WHERE r.from_id=e.id OR r.to_id=e.id)""").fetchone()[0]
        unaudited = self.db.execute("SELECT COUNT(*) FROM security_subjects WHERE state IN ('unknown','awaiting_audit')").fetchone()[0]
        return {"at": now, "accidental_duplicates": [dict(r) for r in duplicates],
                "valuable_redundancy": self.db.execute("SELECT COUNT(*) FROM relations WHERE relation_type IN ('fallback_for','alternative_to')").fetchone()[0],
                "stale_assertions": stale, "unresolved_contradictions": conflicts,
                "orphaned_entities": orphaned, "unaudited_subjects": unaudited,
                "automatic_deletion": False}

    def coverage(self) -> dict[str, Any]:
        capabilities = self.search("capability")
        rows = [{"id": item["id"], "resilience": self.resilience(item["id"]),
                 "maturity": self.maturity(item["id"])} for item in capabilities]
        return {"capabilities": rows, "count": len(rows),
                "uncovered": [x["id"] for x in rows if x["resilience"]["state"] == "uncovered"]}

    def event_history(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM events ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for row in rows:
            item = dict(row); item["payload"] = json.loads(item.pop("payload_json")); out.append(item)
        return out

    def generate_work(self, kind: str, subject_id: str | None, rationale: Any,
                      context: MutationContext) -> dict[str, Any]:
        allowed = {"coverage", "resilience", "security", "entropy", "repair", "upgrade",
                   "benchmark", "retirement", "storage-scrub", "storage-deduplicate",
                   "storage-rebalance", "storage-garbage-collection"}
        if kind not in allowed: raise ValueError(f"unknown governed work kind: {kind}")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            work_id = "WO-" + uuid.uuid4().hex[:10]
            db.execute("INSERT INTO work_orders VALUES(?,?,?,?,?,?,?)",
                       (work_id, kind, subject_id, "proposed", canonical(rationale), utcnow(), rev))
            return {"work_order": work_id, "kind": kind, "status": "proposed",
                    "executed": False, "automatic_deletion": False}
        return self.mutate("work.generate", context, apply)

    def record_learning(self, kind: str, outcome: Any, evidence: Any,
                        context: MutationContext, *, decision_id: str | None = None,
                        implementation_id: str | None = None,
                        environment_id: str | None = None,
                        occurred_at: str | None = None) -> dict[str, Any]:
        if kind not in {"outcome", "compatibility", "failure", "recovery", "confidence"}:
            raise ValueError("unknown learning kind")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            learning_id = "LRN-" + uuid.uuid4().hex[:12]
            db.execute("INSERT INTO learning VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (learning_id, decision_id, implementation_id, environment_id, kind,
                        canonical(outcome), canonical(evidence), occurred_at or utcnow(), utcnow(), rev))
            return {"learning_id": learning_id, "kind": kind,
                    "historical_decision_rewritten": False}
        return self.mutate("learning.record", context, apply)

    def transition_assertion(self, assertion_id: str, state: str,
                             context: MutationContext) -> dict[str, Any]:
        if state not in EPISTEMIC_STATES: raise ValueError("invalid epistemic state")
        row = self.db.execute("SELECT subject_id FROM assertions WHERE id=?", (assertion_id,)).fetchone()
        if not row: raise ValueError(f"unknown assertion: {assertion_id}")
        transition_id = "A-" + uuid.uuid4().hex
        return self.observe(assertion_id=transition_id, subject_id=assertion_id,
            predicate="verification_state", value=state, source_id="ARC-governance",
            source_type="internal", acquisition_method="governed transition", evidence=[assertion_id],
            base_confidence=1.0, volatility="standard", context=context, assertion_kind="policy",
            authority=context.actor, verification_state=state,
            expires_at=utcnow() if state == "expired" else None)

    def transition_security(self, security_id: str, state: str, reason: str,
                            context: MutationContext) -> dict[str, Any]:
        if state not in {"security_degraded", "suspected", "quarantined", "prohibited"}:
            raise ValueError("invalid fail-closed security transition")
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            if not db.execute("SELECT 1 FROM security_subjects WHERE id=?", (security_id,)).fetchone():
                raise ValueError(f"unknown security subject: {security_id}")
            db.execute("UPDATE security_subjects SET state=?,revision=? WHERE id=?", (state, rev, security_id))
            if state in {"quarantined", "prohibited"}:
                db.execute("UPDATE audit_queue SET state='blocked',reason=?,revision=? WHERE security_id=?",
                           (reason, rev, security_id))
            return {"security_id": security_id, "state": state, "reason": reason,
                    "eligibility": "denied"}
        return self.mutate(f"security.{state}", context, apply)

    @staticmethod
    def _candidate_score(candidate: dict[str, Any]) -> float:
        p = candidate.get("payload", candidate)
        immediate = sum(float(p.get(k, 0)) for k in ("quality", "cost_efficiency", "reversibility", "resilience")) / 4
        optionality = float(p.get("optionality", 0))
        return round(.8 * immediate + .2 * optionality, 6)

    def resolve(self, objective_id: str, *, registry_fingerprint: str = "unknown",
                policy: dict[str, Any] | None = None) -> dict[str, Any]:
        objective = self.entity(objective_id)
        if not objective:
            return {"state": "unknown", "reason": "objective is not known", "objective_id": objective_id}
        current_assertions = self.assertions(objective_id, include_expired=False)
        assertion_ids = [a["id"] for a in current_assertions]
        if assertion_ids:
            marks = ",".join("?" for _ in assertion_ids)
            contradiction = self.db.execute(
                f"SELECT from_id,to_id FROM assertion_links WHERE kind='contradicts' AND (from_id IN ({marks}) OR to_id IN ({marks})) LIMIT 1",
                assertion_ids + assertion_ids).fetchone()
            if contradiction:
                return {"state": "contradictory", "reason": "unresolved contradictory assertions",
                        "objective_id": objective_id, "contradiction": dict(contradiction),
                        "registry_fingerprint": registry_fingerprint}
        candidate_ids = [r[0] for r in self.db.execute("SELECT to_id FROM relations WHERE from_id=? AND relation_type IN ('candidate','resolved_by','implemented_by')", (objective_id,)).fetchall()]
        candidates = [self.entity(x) for x in candidate_ids]; candidates = [x for x in candidates if x]
        comparisons = []
        for c in candidates:
            p = c["payload"]; exclusions = []
            if p.get("policy_eligible") is False: exclusions.append("policy")
            if p.get("environment_compatible") is False: exclusions.append("environment")
            if p.get("confidence") is None or float(p.get("confidence", 0)) < .5:
                exclusions.append("insufficient_evidence")
            subjects = self.db.execute("""SELECT id,state,artifact_digest,version_id,last_assessed_at
              FROM security_subjects WHERE implementation_id=? OR version_id=?
              ORDER BY COALESCE(last_assessed_at,'') DESC,id""", (c["id"], c["id"])).fetchall()
            eligible_subjects = []
            for subject in subjects:
                if subject["state"] not in ELIGIBLE_SECURITY:
                    continue
                artifact = self.db.execute("""SELECT id FROM entities WHERE entity_type='artifact'
                  AND json_extract(payload_json,'$.content_digest')=? ORDER BY id LIMIT 1""",
                  (subject["artifact_digest"],)).fetchone()
                eligible_subjects.append({"security_id": subject["id"], "state": subject["state"],
                    "artifact_digest": subject["artifact_digest"], "artifact_id": artifact[0] if artifact else None,
                    "version_id": subject["version_id"], "last_assessed_at": subject["last_assessed_at"]})
            if not eligible_subjects: exclusions.append("security")
            comparisons.append({"id": c["id"], "eligible": not exclusions, "exclusions": exclusions,
                                "score": self._candidate_score(c), "optionality": p.get("optionality", 0),
                                "strategic_dependencies": p.get("critical_dependencies", []), "payload": p,
                                "eligible_security_subjects": eligible_subjects})
        eligible = [x for x in comparisons if x["eligible"]]
        if not eligible:
            return {"state": "investigation_required" if candidates else "unknown",
                    "reason": "no eligible implementation", "objective_id": objective_id,
                    "candidates": comparisons, "registry_fingerprint": registry_fingerprint}
        selected = max(eligible, key=lambda x: (x["score"], x["optionality"], x["id"]))
        selected = {**selected, "selected_security_subject": selected["eligible_security_subjects"][0]}
        op = objective["payload"]
        return {"state": "selected", "objective_id": objective_id,
                "requested_constraints": op.get("constraints", {}),
                "required_operations": op.get("operations", []),
                "required_capabilities": op.get("capabilities", []),
                "interface_requirements": op.get("interfaces", []),
                "recipe_requirements": op.get("recipes", []),
                "selected": selected, "candidates": comparisons, "candidate_set_complete": True,
                "rejected": [{"id": x["id"], "reasons": x["exclusions"] or ["lower frontier"]}
                             for x in comparisons if x["id"] != selected["id"]],
                "weights": {"immediate": .8, "strategic_optionality": .2},
                "policy": policy or {}, "registry_fingerprint": registry_fingerprint}

    def record_decision(self, decision_id: str, objective_id: str, context: MutationContext,
                        registry_fingerprint: str, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        self.validate_id(decision_id, "decision")
        trace = self.resolve(objective_id, registry_fingerprint=registry_fingerprint, policy=policy)
        trace.update({"decision_id": decision_id, "confidence_snapshot": {
            a["id"]: a["effective_confidence"] for a in self.assertions(objective_id)},
            "security_snapshot": self.security_posture(), "authority_and_approvals": [],
            "execution_receipts": [], "learning_updates": [], "captured_at": utcnow()})
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            sig = self._signature(trace)
            db.execute("INSERT INTO decision_traces VALUES(?,?,?,?,?,?,?)",
                       (decision_id, objective_id, canonical(trace), registry_fingerprint, sig, utcnow(), rev))
            return {"decision_id": decision_id, "state": trace["state"], "selected": trace.get("selected"), "signature": sig}
        return self.mutate("decision.record", context, apply)

    def activate_pack(self, pack_id: str, profile: str, context: MutationContext) -> dict[str, Any]:
        if profile not in {"minimal", "offline", "full", "restricted"}:
            raise ValueError("pack profile must be minimal, offline, full, or restricted")
        pack = self.entity(pack_id)
        if not pack or pack["entity_type"] != "pack": raise ValueError(f"unknown pack: {pack_id}")
        capabilities = pack["payload"].get("capabilities", [])
        prepared, degraded = [], []
        for capability_id in capabilities:
            state = self.resilience(capability_id)
            if state["eligible"]: prepared.append({"capability_id": capability_id, "eligible": state["eligible"]})
            else: degraded.append({"capability_id": capability_id, "state": state["state"]})
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            return {"pack_id": pack_id, "profile": profile, "prepared_paths": prepared,
                    "degraded": degraded, "started_services": [], "silent_substitution": False,
                    "state": "degraded" if degraded else "prepared"}
        return self.mutate("pack.activate", context, apply)

    def replay_decision(self, decision_id: str) -> dict[str, Any]:
        row = self.db.execute("SELECT * FROM decision_traces WHERE id=?", (decision_id,)).fetchone()
        if not row: raise ValueError(f"unknown decision: {decision_id}")
        trace = json.loads(row["trace_json"])
        return {"mode": "replay", "decision_id": decision_id, "recomputed": trace,
                "registry_fingerprint": row["registry_fingerprint"], "signature": row["signature"],
                "matches_original": self._signature(trace) == row["signature"]}

    def compare_decision(self, decision_id: str, registry_fingerprint: str) -> dict[str, Any]:
        row = self.db.execute("SELECT * FROM decision_traces WHERE id=?", (decision_id,)).fetchone()
        if not row: raise ValueError(f"unknown decision: {decision_id}")
        before = json.loads(row["trace_json"]); current = self.resolve(row["objective_id"], registry_fingerprint=registry_fingerprint)
        return {"mode": "compare", "decision_id": decision_id, "original": before,
                "current": current, "selection_drift": (before.get("selected") or {}).get("id") != (current.get("selected") or {}).get("id"),
                "registry_drift": row["registry_fingerprint"] != registry_fingerprint}

    def storage_status(self) -> dict[str, Any]:
        used = {k: 0 for k in STORAGE_BUDGET}
        for item in self.search("artifact"):
            category = item["payload"].get("storage_category", "qualification")
            used[category] = used.get(category, 0) + int(item["payload"].get("bytes", 0))
        # Qualification evidence and the offline vulnerability database are
        # operational bytes even though they are not canonical Artifact entities.
        # Count regular files without following symlinks so the 1 TB gate cannot
        # be bypassed by auxiliary scanner state.
        auxiliary = [
            Path(os.environ.get("ARC_QUALIFICATION_EVIDENCE", "/srv/home-cloud/arc/qualification-evidence")),
            Path(os.environ.get("ARC_TRIVY_DB", str(Path.home() / ".cache/trivy/db"))),
        ]
        for root in auxiliary:
            if not root.is_dir():
                continue
            counted = 0
            for path in root.rglob("*"):
                if counted >= 1_000_000:
                    break
                try:
                    if path.is_file() and not path.is_symlink():
                        used["qualification"] += path.stat().st_size
                        counted += 1
                except OSError:
                    continue
        total = sum(used.values()); ratio = total / TOTAL_STORAGE_BUDGET
        return {"budget_bytes": TOTAL_STORAGE_BUDGET, "used_bytes": total,
                "utilization": ratio, "categories": {k: {"used": used[k], "budget": v} for k, v in STORAGE_BUDGET.items()},
                "warning": ratio >= .85, "automatic_acquisition_allowed": ratio < .90,
                "explicit_authority_required": ratio >= .95}

    def inventory(self) -> dict[str, Any]:
        entities = {r["entity_type"]: r["n"] for r in self.db.execute("SELECT entity_type,COUNT(*) n FROM entities GROUP BY entity_type")}
        return {"schema": SCHEMA, "revision": self.revision, "entities": entities,
                "assertions": self.db.execute("SELECT COUNT(*) FROM assertions").fetchone()[0],
                "relations": self.db.execute("SELECT COUNT(*) FROM relations").fetchone()[0],
                "decisions": self.db.execute("SELECT COUNT(*) FROM decision_traces").fetchone()[0],
                "security": self.security_posture(), "storage": self.storage_status()}

    def nightly(self, context: MutationContext) -> dict[str, Any]:
        snapshot = {"entropy": self.entropy(), "security": self.security_posture()}
        def apply(db: sqlite3.Connection, rev: int) -> Any:
            work = []
            for kind, count in (("confidence", snapshot["entropy"]["stale_assertions"]),
                                ("security", snapshot["entropy"]["unaudited_subjects"]),
                                ("entropy", snapshot["entropy"]["orphaned_entities"])):
                if count:
                    wid = "WO-" + uuid.uuid4().hex[:10]
                    db.execute("INSERT INTO work_orders VALUES(?,?,?,?,?,?,?)",
                               (wid, kind, None, "proposed", canonical({"count": count}), utcnow(), rev))
                    work.append(wid)
            return {"inspected": snapshot, "generated_work": work, "promoted": 0,
                    "executed": 0, "deleted": 0, "authority_granted": 0}
        return self.mutate("library.nightly", context, apply)

    def verify_chain(self) -> dict[str, Any]:
        previous = None; errors = []
        for row in self.db.execute("SELECT * FROM events ORDER BY seq"):
            body = {"event_id": row["event_id"], "kind": row["kind"], "entity_id": row["entity_id"],
                    "valid_from": row["valid_from"], "valid_to": row["valid_to"],
                    "transaction_time": row["transaction_time"], "actor": row["actor"],
                    "request_hash": row["request_hash"], "idempotency_key": row["idempotency_key"],
                    "lock_scope": row["lock_scope"], "fencing_token": row["fencing_token"],
                    "revision": row["revision"], "payload": json.loads(row["payload_json"]),
                    "previous_hash": row["previous_hash"]}
            expected_hash = "sha256:" + digest(body)
            if row["previous_hash"] != previous: errors.append(f"{row['event_id']}: previous hash mismatch")
            if row["event_hash"] != expected_hash: errors.append(f"{row['event_id']}: content hash mismatch")
            if row["signature"] != self._signature({**body, "event_hash": expected_hash}): errors.append(f"{row['event_id']}: signature mismatch")
            previous = row["event_hash"]
        return {"valid": not errors, "events": self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], "errors": errors}


def mutation_options(args: list[str], revision: int, actor: str, operation: str) -> tuple[MutationContext, list[str]]:
    """Extract governed mutation options while leaving domain arguments intact."""
    values = list(args); options: dict[str, str] = {}
    for flag, key in (("--idempotency", "idempotency"), ("--request-hash", "request_hash"),
                      ("--expected-revision", "revision"), ("--lock-scope", "scope")):
        if flag in values:
            i = values.index(flag)
            if i + 1 >= len(values): raise ValueError(f"{flag} requires a value")
            options[key] = values[i + 1]; del values[i:i + 2]
    if not options.get("idempotency"):
        raise ValueError("mutation requires --idempotency KEY")
    expected = int(options.get("revision", revision))
    request_hash = options.get("request_hash") or "sha256:" + digest({"operation": operation, "args": values})
    scope = options.get("scope") or operation
    return MutationContext(options["idempotency"], request_hash, expected, scope, actor), values


def library_builtin(operation: str, args: list[str], actor: str,
                    registry_fingerprint: str) -> dict[str, Any]:
    """Dispatcher adapter. Complex intake accepts bounded JSON objects, never evaluated code."""
    with LibraryStore() as store:
        from .acquisition import AcquisitionManager
        acquisition = AcquisitionManager(store)
        if operation in {"library.status", "library.inventory"}: return store.inventory()
        if operation == "library.verify": return store.verify_chain()
        if operation == "library.entropy": return store.entropy()
        if operation == "library.coverage": return store.coverage()
        if operation == "library.history":
            return {"history": store.event_history(int(args[0]) if args and args[0].isdigit() else 100)}
        if operation == "security.posture": return store.security_posture()
        if operation == "storage.status": return store.storage_status()
        if operation == "acquisition.source.list": return acquisition.sources()
        if operation == "acquisition.status": return acquisition.status()
        if operation == "entity.search" or operation.startswith("entity.search."):
            entity_type = operation.split(".", 2)[2] if operation.count(".") == 2 else (args[0] if args else None)
            query_args = args if operation.count(".") == 2 else args[1:]
            results = store.search(entity_type, " ".join(query_args))
            return {"results": results, "count": len(results), "entity_type": entity_type}
        if operation == "entity.show":
            if not args: raise ValueError("show requires an ARC id")
            entity = store.entity(args[0]); return {"state": "known" if entity else "unknown", "entity": entity}
        if operation == "entity.history":
            if not args: raise ValueError("history requires an ARC id")
            return {"history": store.history(args[0]), "assertions": store.assertions(args[0])}
        if operation == "assertion.show":
            rows = store.db.execute("SELECT subject_id FROM assertions WHERE id=?", (args[0],)).fetchone() if args else None
            return {"state": "known" if rows else "unknown", "assertions": store.assertions(rows[0]) if rows else []}
        if operation == "capability.resilience": return store.resilience(args[0])
        if operation == "capability.maturity": return store.maturity(args[0])
        if operation == "security.affected": return {"affected_closure": store.affected_closure(args[0])}
        if operation == "decision.replay": return store.replay_decision(args[0])
        if operation == "decision.compare": return store.compare_decision(args[0], registry_fingerprint)
        if operation == "library.resolve": return store.resolve(args[0], registry_fingerprint=registry_fingerprint)
        context, values = mutation_options(args, store.revision, actor, operation)
        if operation == "security.investigate":
            if values: raise ValueError("usage: security investigate --idempotency KEY")
            from .integrity import investigate_findings
            report = investigate_findings(context.actor, store._signature)
            return store.record_learning("outcome", {"smith_investigation": report},
                                         [{"resolution_count": report["investigated"]}], context)
        if operation == "acquisition.source.register":
            if len(values) != 2: raise ValueError("usage: library source register SRC-ID '<JSON>'")
            return acquisition.register_source(values[0], json.loads(values[1]), context)
        if operation == "acquisition.catalogs.seed":
            if values: raise ValueError("usage: library catalogs seed --idempotency KEY")
            return acquisition.seed_default_catalogs(context)
        if operation == "library.foundation.seed":
            if values: raise ValueError("usage: library foundation seed --idempotency KEY")
            from .population import seed_foundation
            return seed_foundation(store, context)
        if operation == "acquisition.enqueue":
            if len(values) != 3: raise ValueError("usage: library acquisition enqueue ACQ-ID SRC-ID '<JSON>'")
            return acquisition.enqueue(values[0], values[1], json.loads(values[2]), context)
        if operation == "acquisition.poll":
            if len(values) != 1: raise ValueError("usage: library acquisition poll SRC-ID")
            return acquisition.poll(values[0], context)
        if operation == "acquisition.retry_blocked_promotions":
            if values: raise ValueError("usage: library acquisition retry --idempotency KEY")
            return acquisition.retry_blocked_promotions(context)
        if operation == "acquisition.run":
            return acquisition.run_one(context)
        if operation == "entity.put" or operation.startswith("entity.put."):
            typed = operation.split(".", 2)[2] if operation.count(".") == 2 else None
            if typed:
                if len(values) != 2: raise ValueError("usage: <type> define <ID> '<JSON>' --idempotency KEY")
                return store.put_entity(values[0], typed, json.loads(values[1]), context)
            if len(values) != 3: raise ValueError("usage: library entity put <type> <ID> '<JSON>' --idempotency KEY")
            return store.put_entity(values[1], values[0], json.loads(values[2]), context)
        if operation == "assertion.observe":
            if len(values) != 2: raise ValueError("usage: assertion observe <ID> '<JSON>' --idempotency KEY")
            data = json.loads(values[1]); return store.observe(assertion_id=values[0], context=context, **data)
        if operation.startswith("assertion.link."):
            if len(values) != 2: raise ValueError("assertion relation requires two assertion ids")
            return store.link_assertions(values[0], values[1], operation.rsplit(".", 1)[1], context)
        if operation.startswith("assertion.state."):
            return store.transition_assertion(values[0], operation.rsplit(".", 1)[1], context)
        if operation == "relation.add":
            if len(values) < 4: raise ValueError("usage: relation add REL-ID FROM TO TYPE")
            return store.add_relation(values[0], values[1], values[2], values[3], context)
        if operation == "security.intake":
            if len(values) != 2: raise ValueError("usage: security intake SEC-ID '<JSON>'")
            return store.intake_security(values[0], context=context, **json.loads(values[1]))
        if operation.startswith("security.tier"):
            tier = int(operation[-1]); data = json.loads(values[1]) if len(values) > 1 else {}
            return store.assess_security(values[0], tier, data.get("evidence", []), data.get("findings", []), context)
        if operation == "security.promote":
            data = json.loads(values[2]) if len(values) > 2 else {}
            return store.promote_security(values[0], values[1], context, **data)
        if operation == "security.bind":
            if len(values) not in {2, 3}: raise ValueError("usage: security bind SEC-ID IMP-ID [VER-ID]")
            return store.bind_security(values[0], values[1], context, values[2] if len(values) == 3 else None)
        if operation == "security.revoke": return store.revoke(values[0], context, " ".join(values[1:]))
        if operation.startswith("security.transition."):
            return store.transition_security(values[0], operation.rsplit(".", 1)[1], " ".join(values[1:]), context)
        if operation == "decision.record": return store.record_decision(values[0], values[1], context, registry_fingerprint)
        if operation == "pack.activate": return store.activate_pack(values[0], values[1] if len(values) > 1 else "minimal", context)
        if operation == "library.nightly": return store.nightly(context)
        if operation.startswith("work.generate."):
            kind = operation.split(".", 2)[2]
            return store.generate_work(kind, values[0] if values else None, {"arguments": values[1:]}, context)
        if operation.startswith("learning.record."):
            kind = operation.split(".", 2)[2]
            data = json.loads(values[0]) if values else {}
            return store.record_learning(kind, data.get("outcome", data), data.get("evidence", []), context,
                                         decision_id=data.get("decision_id"), implementation_id=data.get("implementation_id"),
                                         environment_id=data.get("environment_id"), occurred_at=data.get("occurred_at"))
        raise ValueError(f"unknown library operation: {operation}")
