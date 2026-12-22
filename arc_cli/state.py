from __future__ import annotations

import datetime as dt
import json
import os
import hashlib
import secrets
import sqlite3
import uuid
from pathlib import Path
from typing import Any


class LockConflict(RuntimeError):
    pass


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


try:  # the universal, ever-expanding secret scrubber (works as package or standalone)
    from .redact import scrub_obj as _scrub_obj
except ImportError:
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from redact import scrub_obj as _scrub_obj


def _redact(value: Any) -> Any:
    # Every value persisted to the request ledger passes through the machine-wide scrubber:
    # secret-named fields are dropped wholesale, and ALL strings (incl. captured stdout/stderr)
    # are regex-scrubbed of every known key shape — so no key of any type reaches the ledger,
    # while non-secret output is preserved for history/replay.
    return _scrub_obj(value)


def _redact_args(args: list[Any]) -> list[Any]:
    return _scrub_obj(args)


class StateStore:
    """Transactional request, approval, and event ledger for both CLI surfaces."""

    def __init__(self, path: str | None = None):
        configured = path or os.environ.get("ARC_CLI_STATE")
        if configured:
            self.path = Path(configured)
        else:
            base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
            self.path = base / "arc" / "cli.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=10)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self._migrate()

    def _migrate(self) -> None:
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS requests (
              id TEXT PRIMARY KEY,
              request_hash TEXT NOT NULL,
              command_id TEXT NOT NULL,
              args_json TEXT NOT NULL,
              actor_json TEXT NOT NULL,
              model TEXT NOT NULL,
              state TEXT NOT NULL,
              created_at TEXT NOT NULL,
              finished_at TEXT,
              result_json TEXT
            );
            CREATE INDEX IF NOT EXISTS requests_hash ON requests(request_hash);
            CREATE TABLE IF NOT EXISTS approvals (
              id TEXT PRIMARY KEY,
              request_id TEXT NOT NULL REFERENCES requests(id),
              request_hash TEXT NOT NULL,
              requested_by TEXT NOT NULL,
              status TEXT NOT NULL,
              created_at TEXT NOT NULL,
              decided_at TEXT,
              decided_by TEXT,
              reason TEXT,
              expires_at TEXT,
              consumed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status, created_at);
            CREATE TABLE IF NOT EXISTS events (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              occurred_at TEXT NOT NULL,
              kind TEXT NOT NULL,
              request_id TEXT,
              payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS locks (
              resource TEXT PRIMARY KEY,
              request_id TEXT NOT NULL,
              actor_id TEXT NOT NULL,
              acquired_at TEXT NOT NULL,
              expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
              id TEXT PRIMARY KEY,
              token_hash TEXT NOT NULL UNIQUE,
              actor_id TEXT NOT NULL,
              role TEXT NOT NULL,
              created_at TEXT NOT NULL,
              expires_at TEXT NOT NULL,
              revoked_at TEXT
            );
            CREATE TABLE IF NOT EXISTS incidents (
              id TEXT PRIMARY KEY,
              title TEXT NOT NULL,
              status TEXT NOT NULL,
              opened_at TEXT NOT NULL,
              opened_by TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              closed_at TEXT,
              closed_by TEXT
            );
            CREATE TABLE IF NOT EXISTS incident_events (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              incident_id TEXT NOT NULL REFERENCES incidents(id),
              occurred_at TEXT NOT NULL,
              kind TEXT NOT NULL,
              actor_id TEXT NOT NULL,
              note TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS incidents_status ON incidents(status, updated_at);
            CREATE INDEX IF NOT EXISTS incident_events_incident ON incident_events(incident_id, occurred_at);
            CREATE TABLE IF NOT EXISTS factory_plans (
              id TEXT PRIMARY KEY,
              objective TEXT NOT NULL,
              state TEXT NOT NULL,
              created_by TEXT NOT NULL,
              audit_json TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              handoff_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS factory_plan_steps (
              id TEXT PRIMARY KEY,
              plan_id TEXT NOT NULL REFERENCES factory_plans(id),
              ordinal INTEGER NOT NULL,
              title TEXT NOT NULL,
              command_id TEXT,
              state TEXT NOT NULL,
              owner_id TEXT,
              required_evidence TEXT NOT NULL,
              verification TEXT NOT NULL,
              rollback TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              UNIQUE(plan_id, ordinal)
            );
            CREATE TABLE IF NOT EXISTS factory_work_offers (
              id TEXT PRIMARY KEY,
              plan_id TEXT REFERENCES factory_plans(id),
              step_id TEXT REFERENCES factory_plan_steps(id),
              title TEXT NOT NULL,
              proposed_by TEXT NOT NULL,
              claimed_by TEXT,
              state TEXT NOT NULL,
              evidence_json TEXT NOT NULL DEFAULT '{}',
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS factory_plans_state ON factory_plans(state, updated_at);
            CREATE INDEX IF NOT EXISTS factory_offers_state ON factory_work_offers(state, updated_at);
            CREATE TABLE IF NOT EXISTS factory_agents (id TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL, capabilities_json TEXT NOT NULL, budget_json TEXT NOT NULL, current_task TEXT, last_heartbeat_at TEXT, last_receipt TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_jobs (id TEXT PRIMARY KEY, command_id TEXT NOT NULL, state TEXT NOT NULL, requested_by TEXT NOT NULL, assigned_to TEXT, input_json TEXT NOT NULL, policy_json TEXT NOT NULL, verification TEXT NOT NULL, rollback TEXT NOT NULL, handoff_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_handoffs (id TEXT PRIMARY KEY, job_id TEXT, from_agent TEXT NOT NULL, to_agent TEXT, state TEXT NOT NULL, payload_json TEXT NOT NULL, expires_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_deliveries (
              id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, job_id TEXT,
              target_agent TEXT NOT NULL, payload_json TEXT NOT NULL, state TEXT NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0, lease_until TEXT, last_error TEXT,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS factory_deliveries_target_state
              ON factory_deliveries(target_agent, state, updated_at);
            CREATE TABLE IF NOT EXISTS factory_halts (scope TEXT PRIMARY KEY, state TEXT NOT NULL, reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, released_at TEXT);
            CREATE TABLE IF NOT EXISTS factory_capabilities (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES factory_agents(id), job_id TEXT, capability TEXT NOT NULL, scope TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_job_receipts (id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES factory_jobs(id), kind TEXT NOT NULL, state TEXT NOT NULL, verifier TEXT NOT NULL, evidence_json TEXT NOT NULL, evidence_sha256 TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_job_keys (idempotency_key TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES factory_jobs(id), created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_ownerships (resource_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, responsible_seat TEXT NOT NULL, service_tier TEXT NOT NULL, rollback_owner TEXT NOT NULL, escalation TEXT NOT NULL, classification TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_freezes (scope TEXT PRIMARY KEY, reason TEXT NOT NULL, created_by TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS factory_agent_events (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES factory_agents(id), kind TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL);
            """
        )
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def begin_request(self, request_id: str, request_hash: str, command_id: str,
                      args: list[str], actor: dict[str, str], model: str) -> None:
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO requests VALUES (?,?,?,?,?,?,?,?,?,?)",
                (request_id, request_hash, command_id, json.dumps(_redact_args(args)), json.dumps(actor),
                 model, "validating", _now(), None, None),
            )

    def finish_request(self, request_id: str, state: str, result: dict[str, Any]) -> None:
        with self.db:
            self.db.execute(
                "UPDATE requests SET state=?, finished_at=?, result_json=? WHERE id=?",
                (state, _now(), json.dumps(_redact(result), separators=(",", ":")), request_id),
            )

    def event(self, kind: str, payload: dict[str, Any], request_id: str | None = None) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO events(occurred_at,kind,request_id,payload_json) VALUES (?,?,?,?)",
                (_now(), kind, request_id, json.dumps(payload, separators=(",", ":"))),
            )

    def events(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT occurred_at,kind,request_id,payload_json FROM events ORDER BY seq DESC LIMIT ?", (limit,)
        ).fetchall()
        return [{"occurred_at": row["occurred_at"], "kind": row["kind"], "request_id": row["request_id"],
                 "payload": json.loads(row["payload_json"])} for row in rows]

    def open_incident(self, title: str, actor_id: str) -> dict[str, Any]:
        incident_id = "INC-" + uuid.uuid4().hex[:10]
        timestamp = _now()
        with self.db:
            self.db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                            (incident_id, title, "open", timestamp, actor_id, timestamp, None, None))
            self.db.execute("INSERT INTO incident_events(incident_id,occurred_at,kind,actor_id,note) VALUES (?,?,?,?,?)",
                            (incident_id, timestamp, "opened", actor_id, title))
        return self.incident(incident_id) or {}

    def incidents(self, status: str | None = None) -> list[dict[str, Any]]:
        sql, values = "SELECT * FROM incidents", ()
        if status:
            sql += " WHERE status=?"; values = (status,)
        rows = self.db.execute(sql + " ORDER BY updated_at DESC", values).fetchall()
        return [dict(row) for row in rows]

    def incident(self, incident_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return dict(row) if row else None

    def incident_events(self, incident_id: str) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT occurred_at,kind,actor_id,note FROM incident_events WHERE incident_id=? ORDER BY seq", (incident_id,)).fetchall()
        return [dict(row) for row in rows]

    def update_incident(self, incident_id: str, action: str, note: str, actor_id: str) -> dict[str, Any]:
        row = self.incident(incident_id)
        if not row: raise ValueError(f"unknown incident: {incident_id}")
        if action == "close" and row["status"] == "closed": raise ValueError("incident is already closed")
        if action not in {"note", "mitigate", "close"}: raise ValueError(f"invalid incident action: {action}")
        if action in {"mitigate", "close"} and not note: raise ValueError(f"incident {action} requires an evidence note")
        timestamp = _now(); status = "closed" if action == "close" else ("mitigating" if action == "mitigate" else row["status"])
        with self.db:
            self.db.execute("UPDATE incidents SET status=?,updated_at=?,closed_at=?,closed_by=? WHERE id=?",
                            (status, timestamp, timestamp if action == "close" else row["closed_at"], actor_id if action == "close" else row["closed_by"], incident_id))
            self.db.execute("INSERT INTO incident_events(incident_id,occurred_at,kind,actor_id,note) VALUES (?,?,?,?,?)",
                            (incident_id, timestamp, action, actor_id, note or "status recorded"))
        return self.incident(incident_id) or {}

    def create_factory_plan(self, objective: str, actor_id: str, audit: dict[str, Any], steps: list[dict[str, Any]]) -> dict[str, Any]:
        plan_id, timestamp = "PLN-" + uuid.uuid4().hex[:10], _now()
        with self.db:
            self.db.execute("INSERT INTO factory_plans(id,objective,state,created_by,audit_json,created_at,updated_at,handoff_json) VALUES (?,?,?,?,?,?,?,?)",
                            (plan_id, objective, "draft", actor_id, json.dumps(_redact(audit)), timestamp, timestamp, "{}"))
            for ordinal, step in enumerate(steps, 1):
                step_id = f"{plan_id}-S{ordinal:02d}"
                self.db.execute("INSERT INTO factory_plan_steps VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                                (step_id, plan_id, ordinal, step["title"], step.get("command_id"), "pending", None,
                                 step["evidence"], step["verification"], step["rollback"], timestamp, timestamp))
        return self.factory_plan(plan_id) or {}

    def factory_plan(self, plan_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM factory_plans WHERE id=?", (plan_id,)).fetchone()
        if not row: return None
        result = dict(row); result["audit"] = json.loads(result.pop("audit_json")); result["handoff"] = json.loads(result.pop("handoff_json"))
        result["steps"] = [dict(item) for item in self.db.execute("SELECT * FROM factory_plan_steps WHERE plan_id=? ORDER BY ordinal", (plan_id,)).fetchall()]
        return result

    def factory_plans(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT id,objective,state,created_by,created_at,updated_at FROM factory_plans ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def offer_work(self, plan_id: str, step_id: str, title: str, actor_id: str, evidence: dict[str, Any]) -> dict[str, Any]:
        if not self.factory_plan(plan_id): raise ValueError(f"unknown plan: {plan_id}")
        offer_id, timestamp = "OFR-" + uuid.uuid4().hex[:10], _now()
        with self.db:
            self.db.execute("INSERT INTO factory_work_offers VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (offer_id, plan_id, step_id or None, title, actor_id, None, "offered", json.dumps(_redact(evidence)), timestamp, timestamp))
        return self.work_offer(offer_id) or {}

    def work_offer(self, offer_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM factory_work_offers WHERE id=?", (offer_id,)).fetchone()
        if not row: return None
        result = dict(row); result["evidence"] = json.loads(result.pop("evidence_json")); return result

    def claim_work_offer(self, offer_id: str, actor_id: str) -> dict[str, Any]:
        with self.db:
            changed = self.db.execute("UPDATE factory_work_offers SET claimed_by=?,state='claimed',updated_at=? WHERE id=? AND state='offered'",
                                      (actor_id, _now(), offer_id)).rowcount
        if changed != 1: raise ValueError("offer is unavailable or already claimed")
        return self.work_offer(offer_id) or {}

    def register_agent(self, agent_id: str, kind: str, capabilities: list[str], budget: dict[str, Any]) -> dict[str, Any]:
        timestamp=_now()
        with self.db: self.db.execute("INSERT INTO factory_agents VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,state='active',capabilities_json=excluded.capabilities_json,budget_json=excluded.budget_json,updated_at=excluded.updated_at", (agent_id,kind,"active",json.dumps(_redact(capabilities)),json.dumps(_redact(budget)),None,None,None,timestamp,timestamp))
        return self.agent(agent_id) or {}
    def agent(self, agent_id: str) -> dict[str, Any] | None:
        row=self.db.execute("SELECT * FROM factory_agents WHERE id=?",(agent_id,)).fetchone()
        if not row:return None
        value=dict(row); value["capabilities"]=json.loads(value.pop("capabilities_json")); value["budget"]=json.loads(value.pop("budget_json")); return value
    def agents(self) -> list[dict[str, Any]]: return [self.agent(r[0]) for r in self.db.execute("SELECT id FROM factory_agents ORDER BY updated_at DESC").fetchall()]
    def factory_status(self, stale_after_seconds: int = 300) -> dict[str, Any]:
        """Return the supervisor's bounded, read-only view of agent/job liveness.

        An active label without a recent heartbeat is not treated as healthy.  The
        caller gets an explicit ``stale`` flag while the underlying agent state is
        left untouched for auditability and later reconciliation.
        """
        if type(stale_after_seconds) is not int or not 1 <= stale_after_seconds <= 86400:
            raise ValueError("stale_after_seconds must be between 1 and 86400")
        now = dt.datetime.now(dt.timezone.utc)
        agents = []
        for item in self.agents():
            heartbeat = item.get("last_heartbeat_at")
            age = None
            if heartbeat:
                try:
                    age = max(0, (now - dt.datetime.fromisoformat(heartbeat)).total_seconds())
                except ValueError:
                    age = None
            item = {**item, "heartbeat_age_seconds": age,
                    "stale": item.get("state") == "active" and (age is None or age > stale_after_seconds)}
            agents.append(item)
        rows = self.db.execute(
            "SELECT id, command_id, state, requested_by, assigned_to, created_at, updated_at "
            "FROM factory_jobs ORDER BY updated_at DESC LIMIT 100").fetchall()
        jobs = [dict(row) for row in rows]
        for item in jobs:
            try:
                age = max(0, (now - dt.datetime.fromisoformat(item["updated_at"])).total_seconds())
            except ValueError:
                age = None
            item["age_seconds"] = age
            item["stale"] = item["state"] in {"assigned", "running", "claimed", "verifying"} and (age is None or age > stale_after_seconds)
        counts = {}
        for item in jobs:
            counts[item["state"]] = counts.get(item["state"], 0) + 1
        return {"agents": agents, "jobs": jobs, "job_counts": counts,
                "stale_agents": sum(item["stale"] for item in agents),
                "stale_jobs": sum(item["stale"] for item in jobs),
                "stale_after_seconds": stale_after_seconds}

    def reconcile_factory(self, actor: str, stale_after_seconds: int = 300) -> dict[str, Any]:
        """Repair stranded work without replaying an active execution."""
        if type(stale_after_seconds) is not int or not 1 <= stale_after_seconds <= 86400:
            raise ValueError("stale_after_seconds must be between 1 and 86400")
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=stale_after_seconds)
        now = _now()
        drained: list[str] = []
        requeued: list[str] = []
        interrupted: list[str] = []
        with self.db:
            stale_agents = []
            for row in self.db.execute(
                    "SELECT id, last_heartbeat_at FROM factory_agents WHERE state='active'").fetchall():
                heartbeat = row[1]
                try:
                    stale = not heartbeat or dt.datetime.fromisoformat(heartbeat) < cutoff
                except ValueError:
                    stale = True
                if stale:
                    stale_agents.append(row[0])
                    self.db.execute(
                        "UPDATE factory_agents SET state='draining', current_task=?, updated_at=? WHERE id=?",
                        ("stale heartbeat; supervisor recovery required", now, row[0]))
                    drained.append(row[0])
                    self.event("factory.agent.drained", {
                        "agent_id": row[0], "actor": actor, "reason": "stale-heartbeat"})

            if stale_agents:
                placeholders = ",".join("?" for _ in stale_agents)
                rows = self.db.execute(
                    f"SELECT id, assigned_to, state, updated_at FROM factory_jobs "
                    f"WHERE assigned_to IN ({placeholders}) AND state IN "
                    "('assigned','running','claimed','verifying')", stale_agents).fetchall()
            else:
                rows = []
            for row in rows:
                try:
                    stale_job = dt.datetime.fromisoformat(row[3]) < cutoff
                except ValueError:
                    stale_job = True
                if not stale_job:
                    continue
                if row[2] == "assigned":
                    self.db.execute(
                        "UPDATE factory_jobs SET assigned_to=NULL, state='queued', updated_at=? WHERE id=?",
                        (now, row[0]))
                    requeued.append(row[0])
                    event_kind, reason = "factory.job.requeued", "assigned agent heartbeat expired before start"
                else:
                    self.db.execute(
                        "UPDATE factory_jobs SET assigned_to=NULL, state='interrupted', updated_at=? WHERE id=?",
                        (now, row[0]))
                    interrupted.append(row[0])
                    event_kind, reason = "factory.job.interrupted", "active job heartbeat expired; replay prohibited"
                self.event(event_kind, {"job_id": row[0], "actor": actor, "reason": reason})
        return {"drained_agents": drained, "requeued_jobs": requeued,
                "interrupted_jobs": interrupted, "actor": actor,
                "stale_after_seconds": stale_after_seconds}
    def heartbeat_agent(self, agent_id: str, task: str="") -> dict[str, Any]:
        with self.db: changed=self.db.execute("UPDATE factory_agents SET state='active',current_task=?,last_heartbeat_at=?,updated_at=? WHERE id=?",(task or None,_now(),_now(),agent_id)).rowcount
        if not changed: raise ValueError("unknown agent")
        return self.agent(agent_id) or {}
    def set_agent_state(self, agent_id: str, state: str) -> dict[str, Any]:
        if state not in {"draining","revoked","active"}: raise ValueError("invalid agent state")
        with self.db: changed=self.db.execute("UPDATE factory_agents SET state=?,updated_at=? WHERE id=?",(state,_now(),agent_id)).rowcount
        if not changed: raise ValueError("unknown agent")
        return self.agent(agent_id) or {}
    def halt(self, scope: str, reason: str, actor: str) -> dict[str, Any]:
        with self.db:self.db.execute("INSERT INTO factory_halts VALUES (?,?,?,?,?,NULL) ON CONFLICT(scope) DO UPDATE SET state='halted',reason=excluded.reason,created_by=excluded.created_by,created_at=excluded.created_at,released_at=NULL",(scope,"halted",reason,actor,_now()))
        return dict(self.db.execute("SELECT * FROM factory_halts WHERE scope=?",(scope,)).fetchone())
    def create_job(self, command_id: str, requester: str, inputs: dict[str, Any], verification: str, rollback: str) -> dict[str, Any]:
        key=hashlib.sha256(json.dumps({"command_id":command_id,"inputs":_redact(inputs)},sort_keys=True,separators=(",",":")).encode()).hexdigest()
        existing=self.db.execute("SELECT job_id FROM factory_job_keys WHERE idempotency_key=?",(key,)).fetchone()
        if existing: return self.job(existing["job_id"]) or {}
        job_id,timestamp="JOB-"+uuid.uuid4().hex[:10],_now()
        with self.db:
            self.db.execute("INSERT INTO factory_jobs(id,command_id,state,requested_by,assigned_to,input_json,policy_json,verification,rollback,handoff_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",(job_id,command_id,"queued",requester,None,json.dumps(_redact(inputs)),json.dumps({"idempotency_key":key}),verification,rollback,"{}",timestamp,timestamp))
            self.db.execute("INSERT INTO factory_job_keys VALUES (?,?,?)",(key,job_id,timestamp))
        return self.job(job_id) or {}
    def job(self, job_id: str) -> dict[str, Any] | None:
        row=self.db.execute("SELECT * FROM factory_jobs WHERE id=?",(job_id,)).fetchone()
        if not row:return None
        value=dict(row); value["inputs"]=json.loads(value.pop("input_json")); value["policy"]=json.loads(value.pop("policy_json")); value["handoff"]=json.loads(value.pop("handoff_json")); return value
    def assign_job(self, job_id: str, agent_id: str) -> dict[str, Any]:
        agent=self.agent(agent_id)
        if not agent or agent["state"]!="active": raise ValueError("agent is not active")
        if self.db.execute("SELECT 1 FROM factory_halts WHERE scope IN ('factory','jobs') AND state='halted'").fetchone(): raise ValueError("job execution is halted")
        frozen=self.db.execute("SELECT scope FROM factory_freezes WHERE (scope IN ('factory','jobs') OR scope=?) AND expires_at>?",(agent_id,_now())).fetchone()
        if frozen: raise ValueError("job execution is frozen by maintenance policy")
        active=self.db.execute("SELECT count(*) FROM factory_jobs WHERE assigned_to=? AND state IN ('assigned','running','claimed','verifying')",(agent_id,)).fetchone()[0]
        if active >= int(agent["budget"].get("max_jobs",1)): raise ValueError("agent concurrent-job budget exhausted")
        with self.db: changed=self.db.execute("UPDATE factory_jobs SET assigned_to=?,state='assigned',updated_at=? WHERE id=? AND state='queued'",(agent_id,_now(),job_id)).rowcount
        if not changed: raise ValueError("job unavailable")
        return self.job(job_id) or {}
    def transition_job(self, job_id: str, expected: set[str], target: str, actor: str, note: str="") -> dict[str, Any]:
        allowed={"queued","assigned","running","claimed","verifying","verified","failed","rolled-back"}
        if target not in allowed: raise ValueError("invalid job state")
        with self.db:
            current=self.db.execute("SELECT state,assigned_to FROM factory_jobs WHERE id=?",(job_id,)).fetchone()
            if not current: raise ValueError("unknown job")
            if current["state"] not in expected: raise ValueError(f"job is {current['state']}; expected one of {sorted(expected)}")
            self.db.execute("UPDATE factory_jobs SET state=?,updated_at=? WHERE id=?",(target,_now(),job_id))
            self.event("job.transition",{"job_id":job_id,"from":current["state"],"to":target,"actor":actor,"note":note})
        return self.job(job_id) or {}
    def record_job_receipt(self, job_id: str, kind: str, state: str, verifier: str, evidence: dict[str, Any]) -> dict[str, Any]:
        if not self.job(job_id): raise ValueError("unknown job")
        canonical=json.dumps(_redact(evidence),sort_keys=True,separators=(",",":")); digest=hashlib.sha256(canonical.encode()).hexdigest(); rid="JRC-"+uuid.uuid4().hex[:12]
        with self.db:
            self.db.execute("INSERT INTO factory_job_receipts VALUES (?,?,?,?,?,?,?,?)",(rid,job_id,kind,state,verifier,canonical,digest,_now()))
        return {"id":rid,"job_id":job_id,"kind":kind,"state":state,"verifier":verifier,"evidence_sha256":digest}
    def job_receipts(self, job_id: str) -> list[dict[str, Any]]:
        rows=self.db.execute("SELECT * FROM factory_job_receipts WHERE job_id=? ORDER BY created_at",(job_id,)).fetchall()
        return [{**dict(r),"evidence":json.loads(r["evidence_json"])} for r in rows]
    def set_ownership(self, resource_id: str, owner: str, seat: str, tier: str, rollback_owner: str, escalation: str, classification: str) -> dict[str, Any]:
        if classification not in {"public","internal","restricted","secret"}: raise ValueError("invalid data classification")
        with self.db:self.db.execute("INSERT INTO factory_ownerships VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(resource_id) DO UPDATE SET owner_id=excluded.owner_id,responsible_seat=excluded.responsible_seat,service_tier=excluded.service_tier,rollback_owner=excluded.rollback_owner,escalation=excluded.escalation,classification=excluded.classification,updated_at=excluded.updated_at",(resource_id,owner,seat,tier,rollback_owner,escalation,classification,_now()))
        return self.ownership(resource_id) or {}
    def ownership(self, resource_id: str) -> dict[str, Any] | None:
        row=self.db.execute("SELECT * FROM factory_ownerships WHERE resource_id=?",(resource_id,)).fetchone(); return dict(row) if row else None
    def set_freeze(self, scope: str, reason: str, actor: str, minutes: int) -> dict[str, Any]:
        expiry=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=minutes)).isoformat()
        with self.db:self.db.execute("INSERT INTO factory_freezes VALUES (?,?,?,?,?) ON CONFLICT(scope) DO UPDATE SET reason=excluded.reason,created_by=excluded.created_by,expires_at=excluded.expires_at,created_at=excluded.created_at",(scope,reason,actor,expiry,_now()))
        return dict(self.db.execute("SELECT * FROM factory_freezes WHERE scope=?",(scope,)).fetchone())
    def freezes(self) -> list[dict[str, Any]]: return [dict(r) for r in self.db.execute("SELECT * FROM factory_freezes WHERE expires_at>? ORDER BY expires_at",(_now(),)).fetchall()]
    def agent_event(self, agent_id: str, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.agent(agent_id): raise ValueError("unknown agent")
        eid="AEV-"+uuid.uuid4().hex[:12]
        with self.db:self.db.execute("INSERT INTO factory_agent_events VALUES (?,?,?,?,?)",(eid,agent_id,kind,json.dumps(_redact(payload)),_now()))
        return {"id":eid,"agent_id":agent_id,"kind":kind}
    def reconcile_stalled_requests(self, actor: str, minutes: int=15) -> list[dict[str, Any]]:
        cutoff=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=minutes)).isoformat()
        rows=self.db.execute("SELECT id,command_id,created_at FROM requests WHERE state='validating' AND created_at<?",(cutoff,)).fetchall()
        fixed=[]
        with self.db:
            for row in rows:
                result={"ok":False,"state":"interrupted","error":"reconciled after stale validation lease","evidence":[{"kind":"ledger-reconciliation","actor":actor}]}
                self.db.execute("UPDATE requests SET state='interrupted',finished_at=?,result_json=? WHERE id=?",(_now(),json.dumps(result),row["id"]))
                self.db.execute("INSERT INTO events(occurred_at,kind,request_id,payload_json) VALUES (?,?,?,?)",(_now(),"request.reconciled",row["id"],json.dumps({"actor":actor,"reason":"stale-validation","previous_state":"validating"})))
                fixed.append(dict(row))
        return fixed
    def grant_capability(self, agent_id: str, job_id: str, capability: str, scope: str, minutes: int=30) -> dict[str, Any]:
        if not self.agent(agent_id): raise ValueError("unknown agent")
        cid="CAP-"+uuid.uuid4().hex[:12]; expiry=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=minutes)).isoformat()
        with self.db:self.db.execute("INSERT INTO factory_capabilities VALUES (?,?,?,?,?,?,?,?)",(cid,agent_id,job_id or None,capability,scope,expiry,None,_now()))
        return {"id":cid,"agent_id":agent_id,"job_id":job_id,"capability":capability,"scope":scope,"expires_at":expiry}
    def create_handoff(self, job_id: str, from_agent: str, to_agent: str, payload: dict[str, Any], minutes: int=120) -> dict[str, Any]:
        hid="HOF-"+uuid.uuid4().hex[:10]; now=_now(); expiry=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=minutes)).isoformat()
        with self.db:self.db.execute("INSERT INTO factory_handoffs VALUES (?,?,?,?,?,?,?,?,?)",(hid,job_id or None,from_agent,to_agent or None,"offered",json.dumps(_redact(payload)),expiry,now,now))
        return self.handoff(hid) or {}
    def handoff(self,hid: str)->dict[str,Any]|None:
        row=self.db.execute("SELECT * FROM factory_handoffs WHERE id=?",(hid,)).fetchone()
        if not row:return None
        value=dict(row);value["payload"]=json.loads(value.pop("payload_json"));return value
    def accept_handoff(self,hid: str,agent: str)->dict[str,Any]:
        with self.db: changed=self.db.execute("UPDATE factory_handoffs SET to_agent=?,state='accepted',updated_at=? WHERE id=? AND state='offered'",(agent,_now(),hid)).rowcount
        if not changed:raise ValueError("handoff unavailable")
        return self.handoff(hid) or {}

    def enqueue_delivery(self, target_agent: str, payload: dict[str, Any],
                         job_id: str | None = None, idempotency_key: str | None = None) -> dict[str, Any]:
        agent = self.agent(target_agent)
        if not agent or agent["state"] not in {"active", "draining"}:
            raise ValueError("target agent is not registered")
        if not isinstance(payload, dict) or not payload:
            raise ValueError("delivery payload must be a non-empty object")
        safe = _redact(payload)
        key = idempotency_key or hashlib.sha256(json.dumps(
            {"target": target_agent, "job": job_id, "payload": safe},
            sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        existing = self.db.execute(
            "SELECT id FROM factory_deliveries WHERE idempotency_key=?", (key,)).fetchone()
        if existing:
            return self.delivery(existing[0]) or {}
        ident, now = "DLV-" + uuid.uuid4().hex[:12], _now()
        with self.db:
            self.db.execute(
                "INSERT INTO factory_deliveries VALUES (?,?,?,?,?,'queued',0,NULL,NULL,?,?)",
                (ident, key, job_id, target_agent, json.dumps(safe), now, now))
            self.event("factory.delivery.queued", {
                "delivery_id": ident, "target_agent": target_agent, "job_id": job_id})
        return self.delivery(ident) or {}

    def delivery(self, delivery_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM factory_deliveries WHERE id=?", (delivery_id,)).fetchone()
        if not row: return None
        value = dict(row)
        value["payload"] = json.loads(value.pop("payload_json"))
        return value

    def _requeue_expired_deliveries(self, now: str) -> None:
        rows = self.db.execute(
            "SELECT id, attempts FROM factory_deliveries WHERE state='leased' AND lease_until<?", (now,)).fetchall()
        for row in rows:
            target = "dead" if row[1] >= 5 else "queued"
            self.db.execute(
                "UPDATE factory_deliveries SET state=?, lease_until=NULL, last_error=?, updated_at=? WHERE id=?",
                (target, "lease expired", now, row[0]))
            self.event("factory.delivery.expired", {"delivery_id": row[0], "state": target})

    def pull_deliveries(self, target_agent: str, limit: int = 10, lease_seconds: int = 300) -> list[dict[str, Any]]:
        if not self.agent(target_agent): raise ValueError("unknown target agent")
        if not 1 <= limit <= 50 or not 30 <= lease_seconds <= 3600:
            raise ValueError("invalid delivery pull bounds")
        now_dt = dt.datetime.now(dt.timezone.utc)
        now, lease_until = now_dt.isoformat(), (now_dt + dt.timedelta(seconds=lease_seconds)).isoformat()
        with self.db:
            self._requeue_expired_deliveries(now)
            rows = self.db.execute(
                "SELECT id FROM factory_deliveries WHERE target_agent=? AND state='queued' "
                "ORDER BY created_at LIMIT ?", (target_agent, limit)).fetchall()
            result = []
            for row in rows:
                changed = self.db.execute(
                    "UPDATE factory_deliveries SET state='leased', attempts=attempts+1, lease_until=?, updated_at=? "
                    "WHERE id=? AND state='queued'", (lease_until, now, row[0])).rowcount
                if changed:
                    self.event("factory.delivery.leased", {"delivery_id": row[0], "target_agent": target_agent})
                    result.append(self.delivery(row[0]))
        return result

    def acknowledge_delivery(self, delivery_id: str, target_agent: str) -> dict[str, Any]:
        now = _now()
        with self.db:
            changed = self.db.execute(
                "UPDATE factory_deliveries SET state='acknowledged', lease_until=NULL, updated_at=? "
                "WHERE id=? AND target_agent=? AND state='leased'", (now, delivery_id, target_agent)).rowcount
            if not changed: raise ValueError("delivery is not leased to this agent")
            self.event("factory.delivery.acknowledged", {"delivery_id": delivery_id, "target_agent": target_agent})
        return self.delivery(delivery_id) or {}

    def fail_delivery(self, delivery_id: str, target_agent: str, error: str,
                      retryable: bool = True) -> dict[str, Any]:
        if not isinstance(error, str) or not error.strip(): raise ValueError("delivery error is required")
        now = _now()
        with self.db:
            row = self.db.execute(
                "SELECT attempts FROM factory_deliveries WHERE id=? AND target_agent=? AND state='leased'",
                (delivery_id, target_agent)).fetchone()
            if not row: raise ValueError("delivery is not leased to this agent")
            state = "queued" if retryable and row[0] < 5 else "dead"
            self.db.execute(
                "UPDATE factory_deliveries SET state=?, lease_until=NULL, last_error=?, updated_at=? WHERE id=?",
                (state, error[:500], now, delivery_id))
            self.event("factory.delivery.failed", {"delivery_id": delivery_id, "state": state})
        return self.delivery(delivery_id) or {}

    def acquire_lock(self, resource: str, request_id: str, actor_id: str, ttl_seconds: int) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        expires = now + dt.timedelta(seconds=ttl_seconds)
        try:
            with self.db:
                self.db.execute("DELETE FROM locks WHERE expires_at<=?", (now.isoformat(),))
                self.db.execute(
                    "INSERT INTO locks VALUES (?,?,?,?,?)",
                    (resource, request_id, actor_id, now.isoformat(), expires.isoformat()),
                )
        except sqlite3.IntegrityError as exc:
            row = self.db.execute("SELECT request_id,actor_id,expires_at FROM locks WHERE resource=?",
                                  (resource,)).fetchone()
            holder = dict(row) if row else {"request_id": "unknown"}
            raise LockConflict(f"resource {resource} is locked by {holder['request_id']}") from exc

    def release_lock(self, resource: str, request_id: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM locks WHERE resource=? AND request_id=?", (resource, request_id))

    def issue_session(self, actor_id: str, role: str, ttl_hours: int = 8) -> dict[str, Any]:
        session_id = "SES-" + uuid.uuid4().hex[:12]
        token = session_id + "." + secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=ttl_hours)
        with self.db:
            self.db.execute(
                "INSERT INTO sessions VALUES (?,?,?,?,?,?,?)",
                (session_id, token_hash, actor_id, role, _now(), expires.isoformat(), None),
            )
        return {"session_id": session_id, "token": token, "actor_id": actor_id,
                "role": role, "expires_at": expires.isoformat()}

    def resolve_session(self, token: str) -> dict[str, str] | None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        row = self.db.execute(
            "SELECT id,actor_id,role,expires_at,revoked_at FROM sessions WHERE token_hash=?",
            (token_hash,),
        ).fetchone()
        if not row or row["revoked_at"]:
            return None
        if dt.datetime.fromisoformat(row["expires_at"]) <= dt.datetime.now(dt.timezone.utc):
            return None
        return {"session": row["id"], "id": row["actor_id"], "role": row["role"]}

    def revoke_session(self, session_id: str) -> dict[str, Any]:
        with self.db:
            changed = self.db.execute(
                "UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                (_now(), session_id),
            ).rowcount
        if changed != 1:
            raise ValueError(f"unknown or already revoked session: {session_id}")
        return {"session_id": session_id, "revoked": True}

    def request_approval(self, request_id: str, request_hash: str, requested_by: str,
                         ttl_hours: int = 24) -> str:
        approval_id = "APR-" + uuid.uuid4().hex[:12]
        expires = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=ttl_hours)
        with self.db:
            self.db.execute(
                "INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (approval_id, request_id, request_hash, requested_by, "pending", _now(),
                 None, None, None, expires.isoformat(), None),
            )
        return approval_id

    def approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM approvals"
        params: tuple[str, ...] = ()
        if status:
            sql += " WHERE status=?"
            params = (status,)
        rows = self.db.execute(sql + " ORDER BY created_at DESC", params).fetchall()
        return [dict(row) for row in rows]

    def requests(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT id,request_hash,command_id,args_json,actor_json,model,state,created_at,finished_at "
            "FROM requests ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["args"] = json.loads(item.pop("args_json"))
            item["actor"] = json.loads(item.pop("actor_json"))
            out.append(item)
        return out

    def request_results(self, limit: int = 200) -> list[dict[str, Any]]:
        """Bounded, already-redacted execution records for independent audits."""
        rows = self.db.execute(
            "SELECT id,command_id,args_json,actor_json,model,state,created_at,finished_at,result_json "
            "FROM requests ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["args"] = json.loads(item.pop("args_json")); item["actor"] = json.loads(item.pop("actor_json"))
            raw = item.pop("result_json")
            item["result"] = json.loads(raw) if raw else None
            result.append(item)
        return result

    def approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return dict(row) if row else None

    def decide(self, approval_id: str, decision: str, actor: dict[str, str], reason: str) -> dict[str, Any]:
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be approved or rejected")
        row = self.approval(approval_id)
        if not row:
            raise ValueError(f"unknown approval: {approval_id}")
        if row["status"] != "pending":
            raise ValueError(f"approval is already {row['status']}")
        if actor["id"] == row["requested_by"] and os.environ.get("ARC_ALLOW_SELF_APPROVAL") != "1":
            raise PermissionError("requester and approver must be distinct identities")
        with self.db:
            changed = self.db.execute(
                "UPDATE approvals SET status=?,decided_at=?,decided_by=?,reason=? "
                "WHERE id=? AND status='pending'",
                (decision, _now(), actor["id"], reason, approval_id),
            ).rowcount
        if changed != 1:
            raise RuntimeError("approval changed concurrently")
        return self.approval(approval_id) or {}

    def consume(self, approval_id: str, request_hash: str) -> dict[str, Any]:
        row = self.approval(approval_id)
        if not row:
            raise PermissionError(f"unknown approval: {approval_id}")
        if row["request_hash"] != request_hash:
            raise PermissionError("approval does not match the canonical request")
        if row["status"] != "approved":
            raise PermissionError(f"approval is {row['status']}")
        if row["consumed_at"]:
            raise PermissionError("approval has already been consumed")
        if row["expires_at"] and dt.datetime.fromisoformat(row["expires_at"]) <= dt.datetime.now(dt.timezone.utc):
            raise PermissionError("approval has expired")
        with self.db:
            changed = self.db.execute(
                "UPDATE approvals SET consumed_at=? WHERE id=? AND consumed_at IS NULL",
                (_now(), approval_id),
            ).rowcount
        if changed != 1:
            raise PermissionError("approval was consumed concurrently")
        return row
