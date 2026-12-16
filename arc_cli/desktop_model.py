"""What ARC Desktop shows, computed from AIP data alone and independent of any window toolkit.

Every function here is a pure projection of runtime state that the AIP client has already fetched
and validated. Nothing is cached as truth, and nothing is inferred beyond what the runtime
declared: an unknown is shown as unknown, never filled in.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .aip_client import TERMINAL, check_origin

STATE_LABELS = {
    "accepted": "Accepted", "planning": "Planning", "running": "Running",
    "awaiting_approval": "Needs your approval", "blocked": "Blocked", "verifying": "Verifying",
    "verified": "Verified", "failed": "Failed", "cancelled": "Cancelled",
    "outcome_unknown": "Outcome unknown: reconcile before retrying",
}
EFFECT_ORDER = ("observe", "record", "mutate", "consequential", "destructive")
EFFECT_NOTES = {
    "observe": "reads only",
    "record": "writes records inside the runtime",
    "mutate": "changes external state",
    "consequential": "changes external state with consequences that are hard to undo",
    "destructive": "destroys or irreversibly alters external state",
}


@dataclass(frozen=True)
class ObjectiveRow:
    id: str
    title: str
    state: str
    label: str
    needs_you: bool
    terminal: bool
    note: str


def objective_row(obj: dict) -> ObjectiveRow:
    blockers = obj.get("blockers") or []
    note = ""
    if blockers:
        b = blockers[0]
        note = b.get("detail") or b["kind"]
        if len(blockers) > 1:
            note += f" (+{len(blockers) - 1} more)"
    return ObjectiveRow(obj["id"], obj["title"], obj["state"], STATE_LABELS.get(obj["state"], obj["state"]),
                        any(b["kind"] == "approval" for b in blockers) and obj["state"] == "awaiting_approval",
                        obj["state"] in TERMINAL, note)


def sort_rows(rows: list[ObjectiveRow]) -> list[ObjectiveRow]:
    """Objectives that need a decision first, then active work, then finished work."""
    return sorted(rows, key=lambda r: (not r.needs_you, r.terminal))


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    state: str
    detail: str


@dataclass
class Graph:
    """The objective's plan as a chain of steps, and its acceptance criteria with their evidence."""
    revision: int | None
    steps: list = field(default_factory=list)
    criteria: list = field(default_factory=list)  # (acceptance id, description, result or None)
    unplanned: bool = False


def graph(obj: dict, evidence: list[dict]) -> Graph:
    plan = obj.get("plan")
    g = Graph(plan["revision"] if plan else None, unplanned=plan is None)
    for s in (plan or {}).get("steps", []):
        detail = " · ".join(x for x in (s.get("role"), s.get("capability")) if x)
        g.steps.append(Step(s["id"], s["title"], s["state"], detail))
    results: dict[str, list[str]] = {}
    for e in evidence:
        results.setdefault(e["acceptance_id"], []).append(e["result"])
    for c in obj["acceptance"]:
        got = results.get(c["id"])
        verdict = None if not got else ("pass" if "pass" in got else got[-1])
        g.criteria.append((c["id"], c["description"], verdict))
    return g


@dataclass(frozen=True)
class ApprovalRequest:
    """Everything a person needs to decide one action, exactly as the runtime stated it."""
    objective_id: str
    objective_title: str
    approval_id: str
    capability: str
    effect: str
    effect_note: str
    summary: str
    detail: str
    request_hash: str
    acceptance_digest: str
    evidence_so_far: tuple
    plan: tuple = ()  # the plan the runtime reported with this request, one line per step

    def lines(self) -> list[str]:
        return [
            f"Objective: {self.objective_title} ({self.objective_id})",
            f"Action: {self.summary}",
            f"Why: {self.detail}" if self.detail else "Why: (the runtime gave no detail)",
            f"Capability: {self.capability}",
            f"Effect: {self.effect} ({self.effect_note})",
            f"Request hash: {self.request_hash}",
            f"Acceptance digest: {self.acceptance_digest}",
            "Evidence so far: " + (", ".join(self.evidence_so_far) if self.evidence_so_far else "none"),
            *(["Plan as reported:"] + [f"  {line}" for line in self.plan] if self.plan else ["Plan: the runtime reported none"]),
            "This runtime does not show what the request hash covers, so Desktop cannot check that the plan above is what it binds.",
            "This decision applies only to this exact request hash. A changed action needs a new decision.",
        ]


def approval_requests(obj: dict, evidence: list[dict] = ()) -> list[ApprovalRequest]:
    if obj["state"] != "awaiting_approval":
        return []
    seen = tuple(f"{e['acceptance_id']}={e['result']}" for e in evidence)
    plan = obj.get("plan")
    steps = tuple(f"{s['id']}: {s['title']} [{s['state']}]" + (f" via {s['capability']}" if s.get("capability") else "")
                  for s in (plan or {}).get("steps", []))
    if plan:
        steps = (f"revision {plan['revision']}",) + steps
    out = []
    for b in obj.get("blockers") or []:
        if b["kind"] != "approval" or "action" not in b or "approval_id" not in b:
            continue
        a = b["action"]
        out.append(ApprovalRequest(obj["id"], obj["title"], b["approval_id"], a["capability"], a["effect"],
                                   EFFECT_NOTES.get(a["effect"], "unknown effect"), a["summary"], b.get("detail", ""),
                                   a["request_hash"], obj["acceptance_digest"], seen, steps))
    return out


def timeline(events: list[dict]) -> list[str]:
    out = []
    for e in events:
        data = e.get("data") or {}
        extra = ", ".join(f"{k}={v}" for k, v in sorted(data.items()) if k not in ("chain",) and not isinstance(v, (dict, list)))
        out.append(f"#{e['seq']} {e['at']} {e['type']}" + (f" ({extra})" if extra else ""))
    return out


@dataclass(frozen=True)
class RuntimeHealth:
    origin: str
    transport: str
    runtime: str
    profile: str
    profile_note: str
    features: tuple
    capabilities_by_effect: tuple  # (effect, count)
    unavailable: tuple
    warnings: tuple


def runtime_health(base: str, manifest: dict, capabilities: list[dict]) -> RuntimeHealth:
    origin = check_origin(base)
    rt = manifest["runtime"]
    transport = "HTTPS" if origin.startswith("https://") else "loopback HTTP (this machine or an SSH tunnel)"
    note = {"native": "real runtime: actions can have real effects",
            "reference": "reference runtime: no real external effects",
            "fixture": "fixture runtime: deterministic demonstrations, no real external effects"}.get(rt["profile"], "undeclared")
    counts = {}
    for c in capabilities:
        counts[c["effect"]] = counts.get(c["effect"], 0) + 1
    warnings = []
    if "approvals" not in manifest.get("features", []):
        warnings.append("This runtime does not declare approvals; it cannot ask before acting.")
    if any(c["effect"] in ("consequential", "destructive") for c in capabilities):
        warnings.append("This runtime offers consequential or destructive capabilities.")
    return RuntimeHealth(origin, transport, f"{rt['name']} {rt['version']}", rt["profile"], note,
                         tuple(manifest.get("features", [])),
                         tuple((e, counts[e]) for e in EFFECT_ORDER if e in counts),
                         tuple(c["id"] for c in capabilities if c["availability"] != "available"),
                         tuple(warnings))


def credential_summary(session: dict | None, now: float) -> tuple[list[str], list[str]]:
    """Lines describing the calling credential, and warnings about it."""
    if session is None:
        return ["This runtime does not describe credentials (no session extension)."], []
    from datetime import datetime
    expires = datetime.fromisoformat(session["expires_at"].replace("Z", "+00:00")).timestamp()
    days = (expires - now) / 86400
    lines = [f"Credential: {session['name']} ({session['client_id']})", f"Principal: {session['principal']}",
             f"Scopes: {', '.join(session['scopes'])}", f"Expires: {session['expires_at']} ({max(days, 0):.1f} days)"]
    warnings = []
    scopes = set(session["scopes"])
    if days < 7:
        warnings.append("The session credential expires within a week; ask for a new one.")
    if "approvals:decide" in scopes:
        warnings.append("The session credential can decide approvals. Desktop keeps decisions on a separate credential; "
                        "ask for a session credential without approvals:decide.")
    if not session["principal"].startswith("human"):
        warnings.append(f"This credential's principal is {session['principal']}, not a human.")
    return lines, warnings


def verified_subject(request_hash: str, subject_canonical: str):
    """The parsed approval subject if its exact bytes hash to ``request_hash``, else None.

    Draft extension (docs/proposals/AIP-0.2-DESKTOP-EXTENSIONS.md §4). The bytes are hashed as
    received and never re-encoded, so language differences in canonical JSON cannot matter. A
    decision is offered only for a subject that verifies.
    """
    import hashlib
    import hmac
    import json
    if not isinstance(subject_canonical, str):
        return None
    digest = "sha256:" + hashlib.sha256(subject_canonical.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(digest, request_hash):
        return None
    try:
        return json.loads(subject_canonical)
    except ValueError:
        return None


DECISIONS = ("approve", "deny")
ENVELOPE_VERSION = "aip-decision/1"


def helper_request(origin: str, objective_id: str, approval_id: str, decision: str,
                   subject_canonical: str, request_hash: str, challenge: str, principal_id: str,
                   reason: str | None = None) -> dict | None:
    """The one request Desktop writes to the authorization helper, or None if Desktop must not ask.

    Draft (docs/proposals/ARC-DESKTOP-AUTHORIZATION-HELPER.md). The helper repeats every check
    itself; this only keeps Desktop from asking for something the helper or runtime would refuse.
    """
    import hashlib
    if decision not in DECISIONS or not isinstance(challenge, str) or not challenge:
        return None
    if not isinstance(principal_id, str) or not principal_id:
        return None
    if verified_subject(request_hash, subject_canonical) is None:
        return None
    return {"origin": check_origin(origin), "objective_id": objective_id, "approval_id": approval_id,
            "decision": decision, "subject_canonical": subject_canonical, "request_hash": request_hash,
            "plan_sha256": request_hash, "principal_id": principal_id, "challenge": challenge,
            "reason_sha256": None if reason is None else "sha256:" + hashlib.sha256(reason.encode("utf-8")).hexdigest()}


def checked_envelope(request: dict, envelope_canonical: str) -> dict | None:
    """The helper's signed envelope, parsed, if it states exactly what was asked; else None.

    The runtime's check is authoritative. Desktop refuses to forward an envelope that would bind a
    different runtime, objective, approval, decision, hash or challenge than the person was asked about.
    """
    import json
    if not isinstance(envelope_canonical, str):
        return None
    try:
        env = json.loads(envelope_canonical)
    except ValueError:
        return None
    if not isinstance(env, dict) or env.get("v") != ENVELOPE_VERSION:
        return None
    for k in ("origin", "objective_id", "approval_id", "decision", "request_hash", "plan_sha256",
              "principal_id", "challenge", "reason_sha256"):
        if env.get(k) != request[k]:
            return None
    if env["plan_sha256"] != env["request_hash"]:
        return None
    if not isinstance(env.get("key_id"), str) or not env["key_id"].startswith("sha256:"):
        return None
    return env


@dataclass
class DesktopScope:
    """Discard background results from a previous runtime or selection."""
    connection: int = 0
    selection: int = 0

    def reconnect(self) -> None:
        self.connection += 1
        self.selection += 1

    def select(self) -> None:
        self.selection += 1

    def capture(self, selection_bound: bool = False) -> tuple[int, int | None]:
        return self.connection, self.selection if selection_bound else None

    def accepts(self, stamp: tuple[int, int | None]) -> bool:
        connection, selection = stamp
        return connection == self.connection and (selection is None or selection == self.selection)
