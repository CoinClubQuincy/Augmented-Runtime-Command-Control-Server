"""ARC as an AIP 0.1 runtime, ``native`` profile: real work by an unmodified agent CLI.

One capability, ``agent.workspace``: an agent that plans an objective and then, only after the
operator approves that exact plan, produces files in a private per-objective workspace. Work runs
in a server-side worker and is stored in SQLite, so an objective continues while the client is
disconnected and its state, events, artifacts and evidence can be read on reconnection.

Governance (each is tested):
  * R1 acceptance is fixed at submission; R2 ``verified`` only with ``pass`` evidence for every
    criterion, from a deterministic check of the workspace files;
  * R4 exact approval: the plan is hashed (objective, acceptance digest, plan text, tool set) and
    executes only after the operator credential approves that hash; the client credential may
    submit and read but never decide;
  * planning runs the agent with no tools at all; execution allows file tools only (no shell, no web,
    no MCP servers, no session files), confined to the workspace by permission rules, with the
    agent's own credentials and this server's tokens denied to every file tool;
  * R3 an execution interrupted by a restart becomes ``outcome_unknown``, never re-run; planning
    has no effect and simply restarts;
  * what the profile cannot honour (manual checks, observe-only authority, start conditions,
    scope, deadlines, budgets, role constraints) is ``blocked`` with an honest reason, never faked;
  * every event is hash-chained to the previous one.

    python -m arc_cli.aip_native token client.token
    python -m arc_cli.aip_native token operator.token
    python -m arc_cli.aip_native serve --db aip.db --workspaces DIR --agent /path/to/claude \\
        --client-token-file client.token --operator-token-file operator.token --deny-read PATH ...
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from .aip_server import BASE, MAX_BODY, Refusal, iso, sha
from .portfolio_api import new_token, read_token
from .portfolio_graph import canonical

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop" / "aip" / "tools"))
from aip_validate import validate  # noqa: E402

VERSION = "0.1.0"
CAPABILITY_ID = "agent.workspace"
EFFECTS = ["observe", "record", "mutate", "consequential", "destructive"]
EXEC_TOOLS = "Read,Write,Edit,Glob,Grep"
PLAN_TIMEOUT = 300
EXEC_TIMEOUT = 900
MAX_PLAN = 8000
MAX_FILES = 50
MAX_FILE_BYTES = 5 * 1024 * 1024
TERMINAL = {"verified", "failed", "cancelled", "outcome_unknown"}
OBJ = re.compile(rf"^{BASE}/objectives/(ob-[0-9a-f]{{32}})"
                 r"(?:/(events|artifacts|evidence|cancel)(?:/(af-[0-9a-f]{16}))?|/approvals/(ap-[0-9a-f]{8}))?$")
MEDIA = {".md": "text/markdown", ".txt": "text/plain", ".json": "application/json", ".html": "text/html",
         ".csv": "text/csv", ".py": "text/x-python", ".swift": "text/x-swift", ".js": "text/javascript",
         ".ts": "text/x-typescript", ".yaml": "application/yaml", ".yml": "application/yaml", ".xml": "application/xml"}


def capability(available=True) -> dict:
    return {"id": CAPABILITY_ID, "kind": "agent", "title": "Workspace agent",
            "summary": "Plans an objective, then after an exact plan approval writes files in a private workspace "
                       "using file tools only (no shell, network or connectors). Verified by deterministic checks of "
                       "the files produced.",
            "effect": "record", "roles": ["planner", "executor"], "skills": ["writing", "analysis", "code"],
            "availability": "available" if available else "unavailable", "locality": "remote",
            "evidence": ["deterministic-check", "hash-chain"], "provider": "claude-code"}


def manifest() -> dict:
    return {"protocol": "aip", "version": "0.1",
            "runtime": {"name": "arc", "version": VERSION, "profile": "native",
                        "description": "ARC running real objectives with a workspace agent: exact plan approval, "
                                       "file-only execution in a private workspace, deterministic verification, "
                                       "hash-chained events. Work continues while clients are disconnected."},
            "auth": {"schemes": ["bearer"]},
            "endpoints": {"capabilities": f"{BASE}/capabilities", "objectives": f"{BASE}/objectives"},
            "features": ["objectives", "events", "approvals", "artifacts", "evidence", "cancel"],
            "limits": {"max_body_bytes": MAX_BODY, "max_page": 200}}


def unsupported(request: dict) -> str | None:
    """Why this profile cannot honour the request, or None."""
    for c in request["acceptance"]:
        check = c["check"]
        if check["kind"] == "manual":
            return f"Criterion '{c['id']}' needs a manual check; this runtime verifies deterministically only."
        if check["kind"] == "capability" and check.get("capability") != CAPABILITY_ID:
            return f"Criterion '{c['id']}' names capability '{check.get('capability')}', which this runtime does not have."
        if check["kind"] == "capability" and set(check) - {"kind", "capability"}:
            return f"Criterion '{c['id']}' has predicates a capability check cannot verify."
        if check["kind"] == "artifact" and "expect" in check:
            return f"Criterion '{c['id']}' uses 'expect', which this runtime cannot evaluate."
    if EFFECTS.index(request["authority"]["max_effect"]) < EFFECTS.index("record"):
        return "The workspace agent records files, which exceeds the requested observe-only authority."
    if request.get("start_condition") or request.get("scope") or any(
            k in request.get("constraints", {}) for k in ("deadline", "budget")):
        return "This runtime cannot enforce the requested start condition, resource scope, deadline or budget."
    for name, role in (request.get("roles") or {}).items():
        if name not in ("planner", "executor", "evaluator") or role.get("constraints"):
            return f"The role requirement '{name}' has constraints this runtime cannot guarantee."
    return None


def plan_prompt(request: dict) -> str:
    criteria = "\n".join(f"- {c['id']}: {c['description']} (check: {json.dumps(c['check'], sort_keys=True)})"
                         for c in request["acceptance"])
    return ("Plan the following objective. You will later carry out your plan with file tools only (Read, Write, "
            "Edit, Glob, Grep) in an empty private working directory: no shell, no network, no other systems. "
            "Reply with a short numbered plan that names every file you will create. Do not do the work now.\n\n"
            f"Title: {request['title']}\nIntent: {request['intent']}\nAcceptance criteria:\n{criteria}")


def exec_system(request: dict, plan: str) -> str:
    return ("You are carrying out an approved plan for an objective. Work only inside the current working directory "
            "and only with the file tools available. Create the files the plan names; do not do anything the plan does "
            "not cover. When finished, reply with one sentence saying what you produced.\n\n"
            f"Objective: {request['title']}\nIntent: {request['intent']}\n\nApproved plan:\n{plan}")


def exec_settings(workspace: str, deny_read: list[str]) -> str:
    deny = []
    for path in deny_read:
        p = os.path.abspath(path)
        for tool in ("Read", "Edit", "Write", "Glob", "Grep"):
            deny += [f"{tool}(/{p})", f"{tool}(/{p}/**)"]
    return json.dumps({"permissions": {"deny": deny, "additionalDirectories": []}}, separators=(",", ":"))


def agent_env(home: str) -> dict:
    env = {"HOME": home, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    for name in ("USER", "LOGNAME"):  # macOS finds the agent's own sign-in in the login Keychain by user
        if os.environ.get(name):
            env[name] = os.environ[name]
    return env


def plan_arguments(agent: str, prompt: str) -> list[str]:
    return [agent, "-p", "--output-format", "json", "--tools", "", "--strict-mcp-config",
            "--permission-mode", "dontAsk", "--no-session-persistence", "--", prompt]


def exec_arguments(agent: str, system: str, settings: str) -> list[str]:
    return [agent, "-p", "--output-format", "json", "--tools", EXEC_TOOLS, "--strict-mcp-config",
            "--permission-mode", "acceptEdits", "--no-session-persistence", "--settings", settings,
            "--system-prompt", system, "--", "Carry out the approved plan now."]


def plan_summary(plan: str) -> str:
    """The plan's first substantive line, shown to the owner with the approval (a bare heading such as
    "Plan:" or Markdown decoration says nothing about the action)."""
    for line in (plan or "").splitlines():
        text = re.sub(r"^[\s#>*_`-]+|[\s*_`]+$", "", line)
        if text and not re.fullmatch(r"(?i)(the\s+)?plan\s*:?", text):
            return text[:160]
    return "the plan"


def result_text(stdout: str) -> str | None:
    """The agent's final reply from ``--output-format json``; None for an error or a CLI-written message."""
    try:
        out = json.loads(stdout)
    except ValueError:
        return None
    if not isinstance(out, dict) or out.get("is_error") or out.get("subtype") not in (None, "success"):
        return None
    text = out.get("result")
    if not isinstance(text, str) or not text.strip() or "Not logged in" in text[:200]:
        return None
    return text


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS objectives(id TEXT PRIMARY KEY, client_request_id TEXT UNIQUE NOT NULL,
            request TEXT NOT NULL, state TEXT NOT NULL, plan TEXT, plan_hash TEXT, started INTEGER NOT NULL DEFAULT 0,
            reason TEXT, created REAL NOT NULL, updated REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS events(objective_id TEXT NOT NULL, seq INTEGER NOT NULL, at REAL NOT NULL,
            type TEXT NOT NULL, data TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(objective_id, seq));
        CREATE TABLE IF NOT EXISTS evidence(objective_id TEXT NOT NULL, acceptance_id TEXT NOT NULL, result TEXT NOT NULL,
            observed TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(objective_id, acceptance_id));
        """)
        self.lock = threading.RLock()

    def close(self):
        self.db.close()

    def tx(self, fn):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                out = fn()
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")
            return out

    def emit(self, oid, kind, data=None):
        last = self.db.execute("SELECT seq, hash FROM events WHERE objective_id=? ORDER BY seq DESC LIMIT 1", (oid,)).fetchone()
        seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, "")
        now = time.time()
        body = canonical({"objective_id": oid, "seq": seq, "at": iso(now), "type": kind, "data": data or {}})
        digest = hashlib.sha256((prev + body).encode()).hexdigest()
        self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?)", (oid, seq, now, kind, canonical(data or {}), digest))

    def set_state(self, oid, state, **fields):
        cols = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE objectives SET state=?, updated=?{', ' + cols if cols else ''} WHERE id=?",
                        (state, time.time(), *fields.values(), oid))

    def row(self, oid):
        r = self.db.execute("SELECT * FROM objectives WHERE id=?", (oid,)).fetchone()
        if not r:
            raise Refusal(404, "not_found", "No objective with that id.")
        return r


class Runtime:
    """The objective store, HTTP-facing operations and the background worker."""

    def __init__(self, db, workspaces, agent, deny_read=(), home=None):
        self.store = Store(db)
        self.workspaces = Path(workspaces)
        self.workspaces.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.agent = str(agent)
        self.home = home or os.environ.get("HOME", "/nonexistent")
        self.deny_read = [str(p) for p in deny_read]
        self.stopping = threading.Event()
        self.current = None  # (oid, Popen) of the agent run in progress
        self.recover()

    # ---- recovery ------------------------------------------------------------------------
    def recover(self):
        def fix():
            for r in self.store.db.execute("SELECT id, state, started FROM objectives WHERE state IN ('planning','running','verifying')").fetchall():
                if r["state"] == "planning":
                    self.store.set_state(r["id"], "accepted")
                elif r["state"] == "running" and r["started"]:
                    self.store.set_state(r["id"], "outcome_unknown",
                                         reason="ARC restarted while the agent was executing; the workspace may be partial.")
                    self.store.emit(r["id"], "outcome.unknown", {"reason": "interrupted during execution"})
                elif r["state"] == "verifying":  # execution finished; evaluate again
                    self.store.set_state(r["id"], "running", started=1)
        self.store.tx(fix)

    # ---- submission ----------------------------------------------------------------------
    def submit(self, request: dict):
        problems = validate("objective-request", request)
        if problems:
            raise Refusal(400, "invalid", "; ".join(problems[:5]))

        def run():
            existing = self.store.db.execute("SELECT id, request FROM objectives WHERE client_request_id=?",
                                             (request["client_request_id"],)).fetchone()
            if existing:
                if existing["request"] != canonical(request):
                    raise Refusal(409, "conflict", "client_request_id was already used with a different request.")
                return 200, existing["id"]
            oid, now = "ob-" + uuid4().hex, time.time()
            reason = unsupported(request)
            self.store.db.execute("INSERT INTO objectives(id,client_request_id,request,state,reason,created,updated) VALUES(?,?,?,?,?,?,?)",
                                  (oid, request["client_request_id"], canonical(request), "blocked" if reason else "accepted", reason, now, now))
            self.store.emit(oid, "objective.accepted", {"acceptance_digest": sha(request["acceptance"])})
            if reason:
                self.store.emit(oid, "blocked", {"kind": "capability", "detail": reason})
            return 201, oid
        status, oid = self.store.tx(run)
        return status, self.objective(oid)

    # ---- reading -------------------------------------------------------------------------
    @staticmethod
    def approval_id(oid: str) -> str:
        return "ap-" + oid[3:11]

    def objective(self, oid: str) -> dict:
        r = self.store.row(oid)
        request = json.loads(r["request"])
        out = {"id": oid, "client_request_id": r["client_request_id"], "title": request["title"], "state": r["state"],
               "acceptance": request["acceptance"], "acceptance_digest": sha(request["acceptance"]),
               "iterations": 1 if r["started"] else 0, "blockers": [],
               "created_at": iso(r["created"]), "updated_at": iso(r["updated"])}
        if r["plan"]:
            if r["state"] in ("verifying", "verified"):
                step = "done"
            elif r["state"] == "running":
                step = "running" if r["started"] else "pending"
            elif r["state"] in ("failed", "cancelled", "outcome_unknown"):
                step = "failed" if r["started"] else "skipped"
            else:
                step = "pending"
            out["plan"] = {"revision": 1, "steps": [
                {"id": "plan", "title": "Plan", "state": "done", "capability": CAPABILITY_ID},
                {"id": "execute", "title": "Execute the approved plan", "state": step, "capability": CAPABILITY_ID}]}
        if r["state"] == "awaiting_approval":
            first = plan_summary(r["plan"])
            out["blockers"] = [{"kind": "approval", "approval_id": self.approval_id(oid),
                                "detail": "Approve this exact plan to let the workspace agent write files:\n" + r["plan"][:2000],
                                "action": {"capability": CAPABILITY_ID, "effect": "record",
                                           "summary": f"Run the approved plan in a private ARC workspace ({first})",
                                           "request_hash": r["plan_hash"]}}]
        elif r["state"] == "blocked":
            out["blockers"] = [{"kind": "capability", "detail": r["reason"]}]
        elif r["state"] == "outcome_unknown":
            out["blockers"] = [{"kind": "unknown-outcome", "detail": r["reason"]}]
        return out

    def events(self, oid: str) -> list[dict]:
        self.store.row(oid)
        rows = self.store.db.execute("SELECT * FROM events WHERE objective_id=? ORDER BY seq", (oid,)).fetchall()
        return [{"objective_id": oid, "seq": e["seq"], "at": iso(e["at"]), "type": e["type"], "data": json.loads(e["data"])}
                for e in rows]

    def chain_intact(self, oid: str) -> bool:
        prev = ""
        for e in self.store.db.execute("SELECT * FROM events WHERE objective_id=? ORDER BY seq", (oid,)).fetchall():
            body = canonical({"objective_id": oid, "seq": e["seq"], "at": iso(e["at"]), "type": e["type"], "data": json.loads(e["data"])})
            if hashlib.sha256((prev + body).encode()).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True

    def workspace(self, oid: str) -> Path:
        return self.workspaces / oid

    def files(self, oid: str) -> list[tuple[str, Path]]:
        """Regular files inside the workspace (symlinks and anything resolving outside it are ignored)."""
        root = self.workspace(oid)
        if not root.is_dir():
            return []
        base = os.path.realpath(root)
        found = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)) and not d.startswith("."))
            for name in sorted(filenames):
                p = Path(dirpath) / name
                if name.startswith(".") or p.is_symlink() or not p.is_file():
                    continue
                if not os.path.realpath(p).startswith(base + os.sep) or p.stat().st_size > MAX_FILE_BYTES:
                    continue
                found.append((str(p.relative_to(root)), p))
                if len(found) >= MAX_FILES:
                    return found
        return found

    @staticmethod
    def artifact_id(name: str) -> str:
        return "af-" + hashlib.sha256(name.encode()).hexdigest()[:16]

    def artifacts(self, oid: str) -> list[dict]:
        self.store.row(oid)
        out = []
        for name, p in self.files(oid):
            data = p.read_bytes()
            out.append({"id": self.artifact_id(name), "objective_id": oid, "name": name,
                        "media_type": MEDIA.get(p.suffix.lower(), "application/octet-stream"), "bytes": len(data),
                        "sha256": sha(data), "created_at": iso(p.stat().st_mtime),
                        "href": f"{BASE}/objectives/{oid}/artifacts/{self.artifact_id(name)}"})
        return out

    def artifact_bytes(self, oid: str, aid: str) -> tuple[bytes, str]:
        self.store.row(oid)
        for name, p in self.files(oid):
            if self.artifact_id(name) == aid:
                return p.read_bytes(), MEDIA.get(p.suffix.lower(), "application/octet-stream")
        raise Refusal(404, "not_found", "No such artifact.")

    def evidence(self, oid: str) -> list[dict]:
        self.store.row(oid)
        rows = self.store.db.execute("SELECT * FROM evidence WHERE objective_id=? ORDER BY acceptance_id", (oid,)).fetchall()
        return [{"id": "ev-" + hashlib.sha256((oid + e["acceptance_id"]).encode()).hexdigest()[:12], "objective_id": oid,
                 "acceptance_id": e["acceptance_id"], "result": e["result"], "method": "deterministic",
                 "producer": "arc.workspace-check", "observed": json.loads(e["observed"]), "iteration": 1,
                 "recorded_at": iso(e["at"])} for e in rows]

    # ---- decisions -----------------------------------------------------------------------
    def decide(self, oid: str, approval_id: str, decision: dict) -> dict:
        problems = validate("approval-decision", decision)
        if problems:
            raise Refusal(400, "invalid", "; ".join(problems[:5]))

        def run():
            r = self.store.row(oid)
            if r["state"] != "awaiting_approval" or approval_id != self.approval_id(oid):
                raise Refusal(409, "conflict", "That approval is not pending.")
            if not hmac.compare_digest(decision["request_hash"], r["plan_hash"]):
                raise Refusal(409, "conflict", "The decision names a different request than the one awaiting approval.")
            self.store.emit(oid, "approval.decided", {"approval_id": approval_id, "decision": decision["decision"]})
            if decision["decision"] == "approve":
                self.store.set_state(oid, "running")
            else:
                self.store.set_state(oid, "failed", reason="The required approval was denied.")
                self.store.emit(oid, "objective.failed", {"reason": "The required approval was denied."})
        self.store.tx(run)
        return self.objective(oid)

    def cancel(self, oid: str) -> dict:
        def run():
            r = self.store.row(oid)
            if r["state"] == "cancelled":
                return False
            if r["state"] in TERMINAL:
                raise Refusal(409, "conflict", f"The objective is already {r['state']}.")
            self.store.set_state(oid, "cancelled")
            self.store.emit(oid, "objective.cancelled", {})
            return True
        if self.store.tx(run):
            current = self.current
            if current and current[0] == oid and current[1].poll() is None:
                current[1].kill()
        return self.objective(oid)

    # ---- worker --------------------------------------------------------------------------
    def tick(self) -> bool:
        """Advance one objective by one stage. True if something happened."""
        r = self.store.db.execute("SELECT * FROM objectives WHERE state IN ('accepted','running') ORDER BY created LIMIT 1").fetchone()
        if not r:
            return False
        if r["state"] == "accepted":
            self._plan(r)
        else:
            self._execute(r)
        return True

    def _run_agent(self, oid, argv, cwd, timeout):
        proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=agent_env(self.home), text=True)
        self.current = (oid, proc)
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return None
        finally:
            self.current = None
        return out if proc.returncode == 0 else None

    def _still(self, oid, state):
        return self.store.row(oid)["state"] == state

    def _plan(self, r):
        oid, request = r["id"], json.loads(r["request"])
        self.store.tx(lambda: (self.store.set_state(oid, "planning"), self.store.emit(oid, "step.started", {"step": "plan"})))
        scratch = tempfile.mkdtemp(prefix="aip-plan-")
        try:
            out = self._run_agent(oid, plan_arguments(self.agent, plan_prompt(request)), scratch, PLAN_TIMEOUT)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        plan = result_text(out or "")

        def finish():
            if not self._still(oid, "planning"):
                return
            if not plan:
                self.store.set_state(oid, "failed", reason="The planning agent was unavailable or returned no plan.")
                self.store.emit(oid, "objective.failed", {"reason": "planning agent unavailable"})
                return
            text = plan.strip()[:MAX_PLAN]
            digest = sha({"objective": oid, "acceptance_digest": sha(request["acceptance"]), "plan": text,
                          "tools": EXEC_TOOLS, "capability": CAPABILITY_ID})
            self.store.set_state(oid, "awaiting_approval", plan=text, plan_hash=digest)
            self.store.emit(oid, "step.finished", {"step": "plan"})
            self.store.emit(oid, "plan.revised", {"revision": 1, "plan_hash": digest})
            self.store.emit(oid, "approval.requested", {"approval_id": self.approval_id(oid), "request_hash": digest})
        self.store.tx(finish)

    def _execute(self, r):
        oid, request = r["id"], json.loads(r["request"])
        root = self.workspace(oid)
        if not r["started"]:
            root.mkdir(mode=0o700, exist_ok=True)
            self.store.tx(lambda: (self.store.set_state(oid, "running", started=1),
                                   self.store.emit(oid, "step.started", {"step": "execute"})))
            argv = exec_arguments(self.agent, exec_system(request, r["plan"]),
                                  exec_settings(str(root), self.deny_read))
            out = self._run_agent(oid, argv, str(root), EXEC_TIMEOUT)
            if not self._still(oid, "running"):
                return
            if result_text(out or "") is None:
                def fail():
                    self.store.set_state(oid, "failed", reason="The executing agent failed or timed out.")
                    self.store.emit(oid, "objective.failed", {"reason": "execution failed"})
                self.store.tx(fail)
                return

        def evaluate():
            if not self._still(oid, "running"):
                return
            self.store.emit(oid, "step.finished", {"step": "execute"})
            for a in self.artifacts(oid):
                self.store.emit(oid, "artifact.created", {"artifact_id": a["id"], "name": a["name"], "sha256": a["sha256"]})
            self.store.set_state(oid, "verifying")
            files = self.artifacts(oid)
            passed = True
            for c in request["acceptance"]:
                check = c["check"]
                if check["kind"] == "capability":
                    ok, observed = bool(files), {"files": len(files)}
                else:
                    match = None
                    for a in files:
                        if check.get("media_type") and a["media_type"] != check["media_type"]:
                            continue
                        if check.get("contains"):
                            data, _ = self.artifact_bytes(oid, a["id"])
                            if check["contains"] not in data.decode("utf-8", "replace"):
                                continue
                        match = a
                        break
                    ok = match is not None
                    observed = {"artifact": match["name"], "sha256": match["sha256"]} if match else {"artifacts": [a["name"] for a in files]}
                passed &= ok
                self.store.db.execute("INSERT OR REPLACE INTO evidence VALUES(?,?,?,?,?)",
                                      (oid, c["id"], "pass" if ok else "fail", canonical(observed), time.time()))
                self.store.emit(oid, "evidence.recorded", {"acceptance_id": c["id"], "result": "pass" if ok else "fail"})
            self.store.emit(oid, "evaluation.passed" if passed else "evaluation.failed", {})
            if passed:
                self.store.set_state(oid, "verified")
                self.store.emit(oid, "objective.verified", {"capability": CAPABILITY_ID})
            else:
                self.store.set_state(oid, "failed", reason="The files produced did not meet every acceptance criterion.")
                self.store.emit(oid, "objective.failed", {"reason": "acceptance not met"})
        self.store.tx(evaluate)

    def work(self):
        while not self.stopping.is_set():
            try:
                busy = self.tick()
            except Exception:  # keep serving; the objective's state already records what happened
                busy = False
            if not busy:
                self.stopping.wait(0.2)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, runtime, client, operator, port=8791, host="127.0.0.1"):
        if client == operator or min(len(client), len(operator)) < 32:
            raise ValueError("separate client and operator credentials are required")
        self.runtime, self.client_token, self.operator_token = runtime, client, operator
        super().__init__((host, port), Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "ARC-AIP/0.1"
    sys_version = ""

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
        if hmac.compare_digest(header.encode(), ("Bearer " + self.server.operator_token).encode()):
            return "operator"
        if hmac.compare_digest(header.encode(), ("Bearer " + self.server.client_token).encode()):
            return "client"
        raise Refusal(401, "unauthorized", "A valid bearer token is required.")

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise Refusal(400, "invalid", "Bad Content-Length.")
        if n > MAX_BODY or n < 0:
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
        rt = self.server.runtime
        if self.headers.get("Origin"):
            return self.reply(403, {"error": {"code": "forbidden", "message": "Browser cross-origin requests are not accepted."}})
        if not write and url.path == "/.well-known/aip.json":
            return self.reply(200, manifest())
        try:
            role = self.role()
            if not write and url.path == f"{BASE}/capabilities":
                return self.reply(200, {"capabilities": [capability(os.access(rt.agent, os.X_OK))], "next": None})
            if url.path == f"{BASE}/objectives":
                if write:
                    status, out = rt.submit(self.body())
                    return self.reply(status, out)
                ids = [r[0] for r in rt.store.db.execute("SELECT id FROM objectives ORDER BY created DESC LIMIT 200")]
                return self.reply(200, {"objectives": [rt.objective(i) for i in ids], "next": None})
            m = OBJ.match(url.path)
            if not m:
                raise Refusal(404, "not_found", "Unknown path.")
            oid, sub, item, approval = m.groups()
            if write and approval:
                if role != "operator":
                    raise Refusal(403, "forbidden", "Only the operator credential may decide approvals.")
                return self.reply(200, rt.decide(oid, approval, self.body()))
            if write and sub == "cancel" and not item:
                self.body()
                return self.reply(200, rt.cancel(oid))
            if write:
                raise Refusal(404, "not_found", "Unknown path.")
            if sub is None:
                return self.reply(200, rt.objective(oid))
            if sub == "events" and not item:
                q = parse_qs(url.query)
                after = int((q.get("after") or ["0"])[0] or 0)
                limit = max(1, min(200, int((q.get("limit") or ["200"])[0])))
                page = rt.events(oid)[after:after + limit]
                return self.reply(200, {"events": page, "next": str(after + len(page))})
            if sub == "artifacts" and not item:
                return self.reply(200, {"artifacts": rt.artifacts(oid)})
            if sub == "artifacts":
                data, media = rt.artifact_bytes(oid, item)
                return self.reply(200, data, media)
            if sub == "evidence" and not item:
                return self.reply(200, {"evidence": rt.evidence(oid)})
            raise Refusal(404, "not_found", "Unknown path.")
        except Refusal as e:
            self.reply(e.status, {"error": {"code": e.code, "message": e.message}})
        except ValueError:
            self.reply(400, {"error": {"code": "invalid", "message": "Invalid input or state."}})


def start(runtime, client, operator, port=0):
    """Serve and work in background threads; returns (server, stop)."""
    server = Server(runtime, client, operator, port)
    worker = threading.Thread(target=runtime.work, daemon=True)
    worker.start()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    def stop():
        runtime.stopping.set()
        server.shutdown()
        worker.join(timeout=10)
        server.server_close()

    return server, stop


def main(argv=None):
    p = argparse.ArgumentParser(description="ARC as an AIP 0.1 runtime (native profile).")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("token").add_argument("path", type=Path)
    s = sub.add_parser("serve")
    s.add_argument("--db", type=Path, required=True)
    s.add_argument("--workspaces", type=Path, required=True)
    s.add_argument("--agent", type=Path, required=True, help="absolute path of the agent CLI")
    s.add_argument("--client-token-file", type=Path, required=True)
    s.add_argument("--operator-token-file", type=Path, required=True)
    s.add_argument("--deny-read", type=Path, action="append", default=[],
                   help="a path no file tool may touch (agent credentials, token files); repeatable")
    s.add_argument("--port", type=int, default=8791)
    a = p.parse_args(argv)
    if a.cmd == "token":
        new_token(a.path)
        return 0
    if not a.agent.is_absolute() or not os.access(a.agent, os.X_OK):
        p.error("--agent must be an absolute path to an executable")
    deny = list(a.deny_read) + [a.client_token_file, a.operator_token_file, a.db]
    runtime = Runtime(a.db, a.workspaces, a.agent, deny_read=deny)
    server, stop = start(runtime, read_token(a.client_token_file), read_token(a.operator_token_file), a.port)
    print(f"ARC AIP runtime (native profile) on http://127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
