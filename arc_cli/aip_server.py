"""ARC as an AIP 0.1 runtime (interop/aip/README.md), backed by the portable fixture graph.

Profile: ``fixture``. This server accepts objectives from any AIP client and advances them through
ARC's durable graph store (arc_cli.portfolio_graph.Store): exact plan-hash approval, an
append-only hash-chained event log, verification, and recovery across restarts. The work itself is
the seven deterministic fixture demonstrations; nothing here touches a live system, provider or
the founder's hosts. An objective that needs anything else is blocked with kind ``capability``,
honestly, rather than accepted and faked.

To run one, an objective names a fixture capability in an acceptance check:

    {"id": "fixed", "description": "...", "check": {"kind": "capability", "capability": "fixture.engineering"}}

Two credentials, as in the fixture gateway: the client token submits and reads; only the operator
token decides approvals.

    python -m arc_cli.aip_server token client.token
    python -m arc_cli.aip_server token operator.token
    python -m arc_cli.aip_server serve --db arc-aip.db --client-token-file client.token --operator-token-file operator.token
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from .portfolio_api import new_token, read_token
from .portfolio_graph import CATALOG, STAGES, Store, canonical, graph

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop" / "aip" / "tools"))
from aip_validate import validate  # noqa: E402

BASE = "/aip/v0.1"
MAX_BODY = 65536
VERSION = "0.1.0"
OBJ = re.compile(rf"^{BASE}/objectives/(ob-[0-9a-f]{{32}})(?:/(events|artifacts|evidence|cancel)(?:/(result))?|/approvals/(ap-[0-9a-f]{{8}}))?$")


def sha(value) -> str:
    data = value if isinstance(value, bytes) else canonical(value).encode()
    return "sha256:" + hashlib.sha256(data).hexdigest()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def capabilities() -> list[dict]:
    caps = []
    for name, (objective, capability) in CATALOG.items():
        caps.append({"id": f"fixture.{name}", "kind": "factory", "title": objective,
                     "summary": f"Deterministic fixture demonstration ({capability}). Executes after an exact plan approval; verified by a deterministic check.",
                     "effect": "record", "availability": "available", "locality": "local", "evidence": ["deterministic-check", "hash-chain"]})
    return caps


class AIPStore:
    """Maps AIP objectives onto fixture runs. Objective metadata lives beside the runs table."""

    def __init__(self, path):
        self.store = Store(path)
        self.db = self.store.db
        self.db.execute("""CREATE TABLE IF NOT EXISTS aip_objectives(id TEXT PRIMARY KEY, client_request_id TEXT UNIQUE NOT NULL,
            request TEXT NOT NULL, run TEXT, blocked TEXT, denied INTEGER NOT NULL DEFAULT 0, cancelled INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL)""")

    def close(self):
        self.store.close()

    # ---- submission ----------------------------------------------------------------------
    def submit(self, request: dict) -> tuple[int, dict]:
        problems = validate("objective-request", request)
        if problems:
            raise Refusal(400, "invalid", "; ".join(problems[:5]))
        return self.store._transaction(lambda: self._submit_in_transaction(request))

    def _submit_in_transaction(self, request: dict) -> tuple[int, dict]:
        row = self.db.execute("SELECT id, request FROM aip_objectives WHERE client_request_id=?", (request["client_request_id"],)).fetchone()
        if row:
            if row["request"] != canonical(request):
                raise Refusal(409, "conflict", "client_request_id was already used with a different request.")
            return 200, self.objective(row["id"])
        fixtures = [c["check"]["capability"][len("fixture."):] for c in request["acceptance"]
                    if c["check"]["kind"] == "capability" and c["check"].get("capability", "").startswith("fixture.")]
        others = [c["id"] for c in request["acceptance"] if not (c["check"]["kind"] == "capability" and c["check"].get("capability", "").startswith("fixture."))]
        blocked, run = None, None
        if others or len(fixtures) != 1 or fixtures[0] not in CATALOG:
            blocked = ("This ARC runtime has the fixture profile. It can satisfy exactly one acceptance check naming a "
                       f"fixture.* capability ({', '.join('fixture.' + n for n in CATALOG)}); criteria {others or 'given'} need capabilities it does not have.")
        elif request.get("roles"):
            blocked = "This ARC runtime has the fixture profile and registers no intelligence or agent capabilities, so no role requirement can be filled."
        elif request["authority"]["max_effect"] == "observe":
            blocked = "The fixture capability records state and exceeds the requested observe-only authority."
        elif request.get("start_condition") or request.get("scope") or any(
                k in request.get("constraints", {}) for k in ("deadline", "budget")):
            blocked = "The fixture profile cannot enforce the requested start condition, resource scope, deadline or budget."
        elif any(set(c["check"]) - {"kind", "capability"} for c in request["acceptance"]):
            blocked = "The fixture profile cannot verify additional acceptance predicates."
        oid = "ob-" + uuid4().hex
        if not blocked:
            run = self.store._submit_in_transaction(fixtures[0])
        self.db.execute("INSERT INTO aip_objectives(id,client_request_id,request,run,blocked,created) VALUES(?,?,?,?,?,?)",
                        (oid, request["client_request_id"], canonical(request), run, blocked, time.time()))
        return 201, self.objective(oid)

    # ---- reading ------------------------------------------------------------------------
    def _row(self, oid: str):
        row = self.db.execute("SELECT * FROM aip_objectives WHERE id=?", (oid,)).fetchone()
        if not row:
            raise Refusal(404, "not_found", "No objective with that id.")
        return row

    def objective(self, oid: str) -> dict:
        row = self._row(oid)
        request = json.loads(row["request"])
        out = {"id": oid, "client_request_id": row["client_request_id"], "title": request["title"],
               "acceptance": request["acceptance"], "acceptance_digest": sha(request["acceptance"]),
               "iterations": 0, "blockers": [], "created_at": iso(row["created"]), "updated_at": iso(row["created"])}
        if row["blocked"]:
            if row["cancelled"]:
                out["state"] = "cancelled"
            else:
                out.update(state="blocked", blockers=[{"kind": "capability", "detail": row["blocked"]}])
            return out
        run = self.store.get(row["run"])
        events = self.store.evidence(row["run"])
        status = run["status"]
        out["state"] = {"queued": "running" if run["cursor"] else "accepted", "awaiting_approval": "awaiting_approval",
                        "verified": "verified", "failed": "failed", "cancelled": "cancelled"}[status]
        if row["denied"]:
            out["state"] = "failed"
        out["iterations"] = 1 if run["cursor"] > STAGES.index("execute") else 0
        steps = []
        for i, stage in enumerate(STAGES):
            state = "done" if i < run["cursor"] else ("failed" if status == "failed" and i == run["cursor"] - 1 else "pending")
            steps.append({"id": stage, "title": stage.capitalize(), "state": state, "capability": f"fixture.{run['name']}"})
        out["plan"] = {"revision": 1, "steps": steps}
        if status == "awaiting_approval" and not row["denied"]:
            out["blockers"] = [{"kind": "approval", "approval_id": self.approval_id(row["run"]),
                                "detail": f"Execute the approved plan for {graph(run['name'])['objective'].lower()}.",
                                "action": {"capability": f"fixture.{run['name']}", "effect": "record",
                                           "summary": "Execute the fixture plan exactly as hashed", "request_hash": "sha256:" + run["plan_hash"]}}]
        return out

    @staticmethod
    def approval_id(run: str) -> str:
        return "ap-" + run[:8]

    def events(self, oid: str) -> list[dict]:
        row = self._row(oid)
        request = json.loads(row["request"])
        stamp = iso(row["created"])
        out = [("objective.accepted", {"acceptance_digest": sha(request["acceptance"])})]
        if row["blocked"]:
            out.append(("blocked", {"kind": "capability"}))
            if row["cancelled"]:
                out.append(("objective.cancelled", {}))
        else:
            name = self.store.get(row["run"])["name"]
            for e in self.store.evidence(row["run"]):
                node, p = e["node"], e["payload"]
                if node == "submitted":
                    out.append(("plan.revised", {"revision": 1, "plan_hash": "sha256:" + p["plan_hash"], "chain": e["hash"]}))
                elif node == "awaiting_approval":
                    out.append(("approval.requested", {"approval_id": self.approval_id(row["run"]), "request_hash": "sha256:" + p["plan_hash"]}))
                elif node == "authorized":
                    out.append(("approval.decided", {"approval_id": self.approval_id(row["run"]), "decision": "approve", "chain": e["hash"]}))
                elif node in ("observe", "discover", "plan", "execute"):
                    out.append(("step.finished", {"step": node, "chain": e["hash"]}))
                    if node == "execute":
                        out.append(("artifact.created", {"artifact_id": "result"}))
                elif node == "verify":
                    out.append(("evaluation.passed" if p["verified"] else "evaluation.failed", {"chain": e["hash"]}))
                    out.append(("evidence.recorded", {"evidence_id": "ev-verify", "result": "pass" if p["verified"] else "fail"}))
                elif node == "reconcile":
                    out.append(("objective.verified", {"chain": e["hash"], "capability": f"fixture.{name}"}))
                elif node == "failed":
                    out.append(("objective.failed", {"reason": p.get("reason", "verification failed")}))
                elif node == "cancelled":
                    out.append(("objective.failed", {"reason": "The required approval was denied."}) if row["denied"] else ("objective.cancelled", {}))
            if self.store.get(row["run"])["status"] == "failed" and out[-1][0] != "objective.failed":
                out.append(("objective.failed", {"reason": "Verification failed; the fixture profile has no correction step."}))
        return [{"objective_id": oid, "seq": i + 1, "at": stamp, "type": t, "data": d} for i, (t, d) in enumerate(out)]

    def artifacts(self, oid: str) -> list[dict]:
        row = self._row(oid)
        if row["blocked"]:
            return []
        run = self.store.get(row["run"])
        if run["output"] is None:
            return []
        data = canonical(run["output"]).encode()
        return [{"id": "result", "objective_id": oid, "name": "result.json", "media_type": "application/json", "bytes": len(data),
                 "sha256": sha(data), "created_at": iso(row["created"]), "href": f"{BASE}/objectives/{oid}/artifacts/result"}]

    def artifact_bytes(self, oid: str) -> bytes:
        row = self._row(oid)
        run = self.store.get(row["run"]) if row["run"] else None
        if not run or run["output"] is None:
            raise Refusal(404, "not_found", "No artifact yet.")
        return canonical(run["output"]).encode()

    def evidence(self, oid: str) -> list[dict]:
        row = self._row(oid)
        if row["blocked"]:
            return []
        request = json.loads(row["request"])
        crit = next(c for c in request["acceptance"] if c["check"]["kind"] == "capability")
        out = []
        for e in self.store.evidence(row["run"]):
            if e["node"] == "verify":
                out.append({"id": "ev-verify", "objective_id": oid, "acceptance_id": crit["id"], "result": "pass" if e["payload"]["verified"] else "fail",
                            "method": "deterministic", "producer": f"fixture.{self.store.get(row['run'])['name']}", "candidate": "result",
                            "observed": {"verified": e["payload"]["verified"], "event_hash": e["hash"]}, "iteration": 1, "recorded_at": iso(row["created"])})
        return out

    # ---- decisions ----------------------------------------------------------------------
    def decide(self, oid: str, approval_id: str, decision: dict) -> dict:
        problems = validate("approval-decision", decision)
        if problems:
            raise Refusal(400, "invalid", "; ".join(problems[:5]))
        row = self._row(oid)
        if not row["run"] or approval_id != self.approval_id(row["run"]):
            raise Refusal(409, "conflict", "That approval is not pending.")
        run = self.store.get(row["run"])
        if run["status"] != "awaiting_approval" or row["denied"]:
            raise Refusal(409, "conflict", "That approval is not pending.")
        if not hmac.compare_digest(decision["request_hash"], "sha256:" + run["plan_hash"]):
            raise Refusal(409, "conflict", "The decision names a different request than the one awaiting approval.")
        if decision["decision"] == "approve":
            self.store.approve(row["run"], run["plan_hash"])
        else:
            self.db.execute("UPDATE aip_objectives SET denied=1 WHERE id=?", (oid,))
            self.store.cancel(row["run"])
        return self.objective(oid)

    def cancel(self, oid: str) -> dict:
        row = self._row(oid)
        current = self.objective(oid)
        if current["state"] == "cancelled":
            return current
        if current["state"] in ("verified", "failed", "outcome_unknown"):
            raise Refusal(409, "conflict", f"The objective is already {current['state']}.")
        if row["blocked"]:
            self.db.execute("UPDATE aip_objectives SET cancelled=1 WHERE id=?", (oid,))
            return self.objective(oid)
        self.store.cancel(row["run"])
        return self.objective(oid)


class Refusal(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def manifest() -> dict:
    return {"protocol": "aip", "version": "0.1",
            "runtime": {"name": "arc", "version": VERSION, "profile": "fixture",
                        "description": "ARC over its portable fixture graph: durable state, exact approval, hash-chained evidence. Deterministic demonstrations only."},
            "auth": {"schemes": ["bearer"]},
            "endpoints": {"capabilities": f"{BASE}/capabilities", "objectives": f"{BASE}/objectives"},
            "features": ["objectives", "events", "approvals", "artifacts", "evidence", "cancel"],
            "limits": {"max_body_bytes": MAX_BODY, "max_page": 200}}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, db, client, operator, port=8771, host="127.0.0.1"):
        if client == operator or min(len(client), len(operator)) < 32:
            raise ValueError("separate client and operator credentials are required")
        self.db_path, self.client_token, self.operator_token = str(db), client, operator
        self.stopping = threading.Event()
        AIPStore(self.db_path).close()
        super().__init__((host, port), Handler)

    def worker(self):
        store = Store(self.db_path, initialize=False)
        try:
            while not self.stopping.is_set():
                if store.tick() is None:
                    self.stopping.wait(0.05)
        finally:
            store.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "ARC-AIP/0.1"

    def log_message(self, *_):
        pass

    def reply(self, code, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def role(self):
        header = self.headers.get("Authorization", "")
        if hmac.compare_digest(header, "Bearer " + self.server.operator_token):
            return "operator"
        if hmac.compare_digest(header, "Bearer " + self.server.client_token):
            return "client"
        raise Refusal(401, "unauthorized", "A valid bearer token is required.")

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise Refusal(413, "too_large", f"Bodies are limited to {MAX_BODY} bytes.")
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise Refusal(400, "invalid", "The body is not JSON.")
        if not isinstance(data, dict):
            raise Refusal(400, "invalid", "The body must be a JSON object.")
        return data

    def do_GET(self):
        self.route(False)

    def do_POST(self):
        self.route(True)

    def route(self, write):
        url = urlsplit(self.path)
        if self.headers.get("Origin"):
            return self.reply(403, {"error": {"code": "forbidden", "message": "Browser cross-origin requests are not accepted."}})
        if not write and url.path == "/.well-known/aip.json":
            return self.reply(200, manifest())
        store = None
        try:
            role = self.role()
            store = AIPStore(self.server.db_path)
            if not write and url.path == f"{BASE}/capabilities":
                return self.reply(200, {"capabilities": capabilities(), "next": None})
            if url.path == f"{BASE}/objectives":
                if write:
                    status, out = store.submit(self.body())
                    return self.reply(status, out)
                ids = [r[0] for r in store.db.execute("SELECT id FROM aip_objectives ORDER BY created DESC LIMIT 200")]
                return self.reply(200, {"objectives": [store.objective(i) for i in ids], "next": None})
            m = OBJ.match(url.path)
            if not m:
                raise Refusal(404, "not_found", "Unknown path.")
            oid, sub, item, approval = m.groups()
            if write and approval:
                if role != "operator":
                    raise Refusal(403, "forbidden", "Only the operator credential may decide approvals.")
                return self.reply(200, store.decide(oid, approval, self.body()))
            if write and sub == "cancel" and not item:
                self.body()
                return self.reply(200, store.cancel(oid))
            if write:
                raise Refusal(404, "not_found", "Unknown path.")
            if sub is None:
                return self.reply(200, store.objective(oid))
            if sub == "events" and not item:
                q = parse_qs(url.query)
                after = int((q.get("after") or ["0"])[0] or 0)
                limit = max(1, min(200, int((q.get("limit") or ["200"])[0])))
                page = store.events(oid)[after:after + limit]
                return self.reply(200, {"events": page, "next": str(after + len(page))})
            if sub == "artifacts" and not item:
                return self.reply(200, {"artifacts": store.artifacts(oid)})
            if sub == "artifacts":
                return self.reply(200, store.artifact_bytes(oid))
            if sub == "evidence" and not item:
                return self.reply(200, {"evidence": store.evidence(oid)})
            raise Refusal(404, "not_found", "Unknown path.")
        except Refusal as e:
            self.reply(e.status, {"error": {"code": e.code, "message": e.message}})
        except ValueError:
            self.reply(400, {"error": {"code": "invalid", "message": "Invalid input or state."}})
        finally:
            if store is not None:
                store.close()


def start(db, client, operator, port=0):
    """Start the server and worker in background threads; returns (server, stop)."""
    server = Server(db, client, operator, port)
    worker = threading.Thread(target=server.worker, daemon=True)
    worker.start()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    def stop():
        server.stopping.set()
        server.shutdown()
        worker.join(timeout=10)
        server.server_close()

    return server, stop


def main(argv=None):
    p = argparse.ArgumentParser(description="ARC as an AIP 0.1 runtime (fixture profile).")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("token").add_argument("path", type=Path)
    s = sub.add_parser("serve")
    s.add_argument("--db", type=Path, required=True)
    s.add_argument("--client-token-file", type=Path, required=True)
    s.add_argument("--operator-token-file", type=Path, required=True)
    s.add_argument("--port", type=int, default=8771)
    a = p.parse_args(argv)
    if a.cmd == "token":
        new_token(a.path)
        return 0
    server, stop = start(a.db, read_token(a.client_token_file), read_token(a.operator_token_file), a.port)
    print(f"ARC AIP runtime (fixture profile) on http://127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
