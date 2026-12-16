"""Source-backed factory observability helpers for the ARC spine.

This module deliberately reads the existing control-plane ledger and allowlisted
factory files.  It never shells out from a search query and it never treats a
missing source as an empty, healthy value.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable
from .planner import rank_intent
from .procenv import DOCKER_ENV, child_env


SCHEMA = "arc.factory/v1"
ROOTS = (
    ("arc", Path("/srv/home-cloud/arc")),
    ("junior", Path("/srv/home-cloud/junior")),
    ("home-cloud", Path.home() / "home-cloud"),
    ("junior-home", Path.home() / "junior"),
)


def _arc_bin() -> Path:
    """ARC's executables: $ARC_BIN, else ~/home-cloud/arc/bin of the account running ARC."""
    return Path(os.environ.get("ARC_BIN", str(Path.home() / "home-cloud" / "arc" / "bin")))


TEXT_SUFFIXES = {".md", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".log", ".py", ".sh"}
DENY_PARTS = {".git", "node_modules", "__pycache__", ".venv", "vendor", "secrets", "credential", "credentials"}
DENY_NAMES = {".env", "id_rsa", "id_ed25519", "authorized_keys", "known_hosts"}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def trust(source: str, fetched_at: str | None = None, *, state: str = "live",
          permission: str = "local-read", error: str | None = None) -> dict[str, Any]:
    return {"source": source, "fetched_at": fetched_at or now(), "state": state,
            "permission": permission, "error": error}


def contract(data: dict[str, Any], sources: list[dict[str, Any]]) -> dict[str, Any]:
    freshness = "live"
    if any(item["state"] == "unavailable" for item in sources): freshness = "partial"
    if sources and all(item["state"] in {"cached", "stale"} for item in sources): freshness = "cached"
    return {"schema": SCHEMA, "generated_at": now(), "freshness": freshness,
            "sources": sources, **data}


def _safe_files(limit: int = 1200) -> Iterable[tuple[str, Path]]:
    count = 0
    seen: set[Path] = set()
    for root_id, root in ROOTS:
        try: root = root.resolve()
        except OSError: continue
        if root in seen or not root.is_dir(): continue
        seen.add(root)
        for base, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if d.lower() not in DENY_PARTS and not d.startswith(".")]
            for name in files:
                if count >= limit: return
                path = Path(base) / name
                if name.lower() in DENY_NAMES or any(x in name.lower() for x in ("secret", "token", "credential", ".pem")):
                    continue
                if path.suffix.lower() not in TEXT_SUFFIXES: continue
                try:
                    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1_000_000: continue
                    path.resolve(strict=True).relative_to(root)
                except (OSError, ValueError): continue
                count += 1
                yield root_id, path


def _lines(path: Path, query: str, limit: int = 8) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError: return hits
    needle = query.casefold()
    for number, line in enumerate(content.splitlines(), 1):
        if needle in line.casefold():
            hits.append({"path": str(path), "line": number, "excerpt": line.strip()[:500]})
            if len(hits) >= limit: break
    return hits


def cited_search(query: str, limit: int = 50) -> dict[str, Any]:
    if not query or len(query.strip()) < 2: raise ValueError("usage: search <at least two characters>")
    citations: list[dict[str, Any]] = []
    roots: set[str] = set()
    for root_id, path in _safe_files():
        found = _lines(path, query, max(1, min(8, limit - len(citations))))
        if found:
            roots.add(root_id); citations.extend(found)
        if len(citations) >= limit: break
    source_state = "live" if citations else "live"
    return contract({"query": query, "citations": citations, "count": len(citations), "truncated": len(citations) >= limit},
                    [trust(f"filesystem:{root}", state=source_state) for root in sorted(roots)] or [trust("allowlisted-factory-filesystem")])


def _seat_status() -> dict[str, Any]:
    command = [str(_arc_bin() / "arc-seat"), "status"]
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=3, env=child_env(arc_config=True))
        return {"state": "live" if p.returncode == 0 else "unavailable", "text": (p.stdout or p.stderr).strip()}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"state": "unavailable", "error": str(exc)}


def _docker() -> dict[str, Any]:
    try:
        p = subprocess.run(["docker", "service", "ls", "--format", "{{.Name}} {{.Replicas}}"], capture_output=True, text=True, timeout=5,
                           env=child_env(DOCKER_ENV))
        if p.returncode: return {"state": "unavailable", "error": p.stderr.strip()[:400]}
        rows = [line for line in p.stdout.splitlines() if line.strip()]
        statuses = {}
        unhealthy = []
        for row in rows:
            match = re.fullmatch(r"(\S+)\s+(\d+)/(\d+)", row.strip())
            if not match or match.group(1) in statuses:
                return {"state": "unavailable", "error": "ambiguous service listing"}
            name, actual, desired = match.groups()
            actual, desired = int(actual), int(desired)
            statuses[name] = {"running": actual, "desired": desired}
            if actual != desired or desired == 0:
                unhealthy.append(row)
        return {"state": "live", "services": len(rows), "unhealthy": unhealthy,
                "service_status": statuses}
    except (OSError, subprocess.TimeoutExpired) as exc: return {"state": "unavailable", "error": str(exc)}


def _latest_aws() -> tuple[dict[str, Any] | None, dict[str, Any]]:
    path = Path(os.environ.get("ARC_AWS_SNAPSHOT", "/srv/home-cloud/arc/aws-topology.json"))
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(raw["generated_at"].replace("Z", "+00:00"))).total_seconds()
        state = "cached" if age <= 900 else "stale"
        return raw, trust(str(path), raw.get("generated_at"), state=state, permission="AWS read-only snapshot")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        return None, trust(str(path), state="unavailable", permission="AWS read-only snapshot", error=str(exc))


def overview(store: Any) -> dict[str, Any]:
    seats, docker = _seat_status(), _docker()
    requests = store.requests(limit=100) if store else []
    approvals = store.approvals("pending") if store else []
    aws, aws_source = _latest_aws()
    active = [row for row in requests if row.get("state") in {"validating", "approval-required", "conflict"}]
    failed = [row for row in requests if row.get("state") in {"failed", "unauthorized"}][:10]
    sources = [trust("arc-seat", state=seats["state"]), trust("docker-service-ls", state=docker["state"]),
               trust("arc-cli-ledger"), aws_source]
    return contract({"seats": seats, "work": {"active": active[:20], "recent_failed": failed,
                     "request_count": len(requests)}, "approvals": {"pending": approvals, "count": len(approvals)},
                     "delivery": {"services": docker}, "aws": aws.get("summary") if aws else None,
                     "alerts": (["AWS topology snapshot is unavailable or stale"] if aws_source["state"] != "cached" else []) +
                               (["one or more Docker services are under-replicated"] if docker.get("unhealthy") else [])}, sources)


def _request_events(store: Any, query: str, limit: int) -> list[dict[str, Any]]:
    if not store: return []
    needle = query.casefold()
    out = []
    for row in store.events(limit=1000):
        blob = json.dumps(row, sort_keys=True).casefold()
        if needle in blob:
            out.append({"at": row["occurred_at"], "kind": row["kind"], "request_id": row.get("request_id"), "source": "arc-cli-ledger", "payload": row["payload"]})
        if len(out) >= limit: break
    return out


def trace(store: Any, query: str) -> dict[str, Any]:
    if not query: raise ValueError("usage: trace <plan|ticket|run|PR|deployment|incident id>")
    events = _request_events(store, query, 100)
    incident_row = store.incident(query) if store and query.startswith("INC-") else None
    if incident_row:
        for row in store.incident_events(query):
            events.append({"at": row["occurred_at"], "kind": f"incident.{row['kind']}", "request_id": query,
                           "source": "arc-incident-ledger", "payload": row})
    documents = cited_search(query, 40)["citations"]
    for citation in documents:
        events.append({"at": None, "kind": "factory.document", "request_id": None, "source": citation["path"], "payload": citation})
    events.sort(key=lambda e: e["at"] or "", reverse=True)
    return contract({"subject": query, "timeline": events, "count": len(events),
                     "note": "timeline joins ledger events with cited factory records; unavailable sources are explicit"},
                    [trust("arc-cli-ledger"), trust("allowlisted-factory-filesystem")])


def evidence(store: Any, query: str) -> dict[str, Any]:
    trace_data = trace(store, query)
    evidence_rows = [item for item in trace_data["timeline"] if item["kind"] in {"command.finished", "factory.document"} or item["kind"].startswith("incident.")]
    return contract({"subject": query, "evidence": evidence_rows, "count": len(evidence_rows)}, trace_data["sources"])


def why(store: Any, query: str) -> dict[str, Any]:
    if not query: raise ValueError("usage: why <id>")
    requests = store.requests(limit=1000) if store else []
    match = next((r for r in requests if r["id"].startswith(query) or r["command_id"] == query), None)
    approval = store.approval(query) if store and query.startswith("APR-") else None
    if approval:
        explanation = f"approval is {approval['status']}"
        facts = approval
    elif match:
        explanation = f"request {match['id']} is {match['state']} because its recorded governed outcome says so"
        facts = match
    elif store and query.startswith("INC-") and store.incident(query):
        facts = store.incident(query) or {}
        explanation = f"incident is {facts['status']} according to its durable incident ledger"
    else:
        linked = cited_search(query, 12)["citations"]
        explanation = "no ledger object matched; showing cited factory references" if linked else "no source-backed record matched"
        facts = {"citations": linked}
    return contract({"subject": query, "explanation": explanation, "facts": facts,
                     "evidence": evidence(store, query)["evidence"][:20]}, [trust("arc-cli-ledger"), trust("allowlisted-factory-filesystem")])


def impact(store: Any, resource: str) -> dict[str, Any]:
    if not resource: raise ValueError("usage: impact <resource>")
    refs = cited_search(resource, 30)["citations"]
    aws, aws_source = _latest_aws()
    aws_hits = []
    if aws:
        for node in aws.get("nodes", []):
            if resource.casefold() in json.dumps(node).casefold(): aws_hits.append(node)
    risk = "high" if any(k in resource.casefold() for k in ("prod", "database", "vpc", "iam", "secret")) else "unknown"
    return contract({"resource": resource, "risk": risk, "factory_references": refs,
                     "aws_resources": aws_hits[:50], "blast_radius": {"known_references": len(refs), "aws_matches": len(aws_hits)},
                     "rollback": "No automatic rollback inferred. Review a registered change preview and require evidence before execution."},
                    [trust("allowlisted-factory-filesystem"), aws_source])


def change_preview(reg: Any, args: list[str], actor: dict[str, Any]) -> dict[str, Any]:
    if not args: raise ValueError("usage: change preview <command-id|command path> [args...]")
    target = reg.by_id.get(args[0])
    rest = args[1:]
    if not target:
        target, rest = reg.match(args, "arc")
    if not target or target.id.startswith(("change.", "approval.")):
        raise ValueError("target must be a registered non-wrapper command")
    return contract({"target": {"id": target.id, "path": target.path, "effect": target.effect,
                                  "args": rest, "summary": target.summary},
                     "actor": actor, "dry_run": f"arc-spine --dry-run {target.path} {' '.join(rest)}".strip(),
                     "requires_approval": target.effect in {"consequential", "destructive"},
                     "required_seats": target.raw.get("seats", []), "evidence_contract": target.raw.get("evidence"),
                     "rollback": target.raw.get("rollback", "No registered automated rollback; define one before approval.")},
                    [trust("arc-command-registry")])


def incident(store: Any, op: str, args: list[str], actor: dict[str, Any]) -> dict[str, Any]:
    if not store: raise RuntimeError("incident ledger unavailable")
    if op == "list": return contract({"incidents": store.incidents(), "count": len(store.incidents())}, [trust("arc-cli-ledger")])
    if op == "open":
        if not args: raise ValueError("usage: incident open <title>")
        return contract({"incident": store.open_incident(" ".join(args), actor["id"])}, [trust("arc-cli-ledger")])
    if not args: raise ValueError(f"usage: incident {op} <INC-ID> [note]")
    incident_id, note = args[0], " ".join(args[1:])
    if op == "status": return contract({"incident": store.incident(incident_id), "events": store.incident_events(incident_id)}, [trust("arc-cli-ledger")])
    if op in {"note", "mitigate", "close"}:
        return contract({"incident": store.update_incident(incident_id, op, note, actor["id"])}, [trust("arc-cli-ledger")])
    raise ValueError(f"unknown incident operation: {op}")


def palette(reg: Any, query: str) -> dict[str, Any]:
    """Keyboard-first fuzzy command palette derived only from the registry."""
    needle = query.casefold().strip()
    rows = []
    for command in reg.commands:
        haystack = f"{command.path} {command.summary} {command.domain}".casefold()
        score = 100 if not needle else (1000 if needle in command.path.casefold() else sum(ch in haystack for ch in needle))
        if score:
            rows.append({"id": command.id, "path": command.path, "summary": command.summary,
                         "effect": command.effect, "score": score,
                         "example": f"arc-spine {command.path}"})
    rows.sort(key=lambda row: (-row["score"], row["path"]))
    return contract({"query": query, "commands": rows[:30], "count": len(rows),
                     "hint": "Use `command examples <id>` for argument contracts; palette never executes a command."},
                    [trust("arc-command-registry")])


def _share_dir() -> Path:
    return Path(os.environ.get("ARC_SHARE_DIR", str(Path.home() / ".local/state/arc/shares")))


def share(store: Any, reg: Any, args: list[str]) -> dict[str, Any]:
    target = args[0] if args else "overview"
    payload = overview(store) if target == "overview" else trace(store, " ".join(args[1:])) if target == "trace" and len(args) > 1 else None
    if payload is None: raise ValueError("usage: share overview | share trace <id>")
    from .redact import scrub_obj
    packet = scrub_obj({"schema": "arc.share/v1", "created_at": now(), "target": target, "payload": payload})
    canonical = json.dumps(packet, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(canonical).hexdigest(); packet["trace_id"] = "SHR-" + digest[:16]; packet["sha256"] = digest
    directory = _share_dir(); directory.mkdir(parents=True, exist_ok=True); directory.chmod(0o700)
    path = directory / f"{packet['trace_id']}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle: json.dump(packet, handle, indent=2); handle.write("\n")
    return contract({"packet": {"trace_id": packet["trace_id"], "sha256": digest, "path": str(path), "target": target,
                                "immutable": True, "redacted": True}}, [trust("arc-cli-ledger"), trust("factory-share-store")])


def policy_test(reg: Any, args: list[str], actor: dict[str, Any], model: str | None) -> dict[str, Any]:
    if not args: raise ValueError("usage: policy test <command-id|command path> [args...]")
    target = reg.by_id.get(args[0]); rest = args[1:]
    if not target: target, rest = reg.match(args, "arc")
    if not target: raise ValueError("unknown registered command")
    profile = reg.model_profile(model or "arc-coder")
    allowed_role = actor.get("role") in target.raw.get("seats", list(reg.roles))
    needs_approval = target.effect in {"consequential", "destructive"}
    return contract({"target": target.id, "args": rest, "actor": actor, "model": {"id": model or "arc-coder", **profile},
                     "simulation": {"role_allowed": allowed_role, "requires_live_seat": target.raw.get("role"),
                                    "requires_approval": needs_approval, "would_require_yes": target.effect != "observe",
                                    "outcome": "approval-required" if needs_approval else ("permitted" if allowed_role else "unauthorized")}},
                    [trust("arc-command-registry"), trust("resolved-identity")])


def onboarding(store: Any, reg: Any, actor: dict[str, Any], mode: str) -> dict[str, Any]:
    overview_data = overview(store)
    safe = [c.path for c in reg.commands if c.effect == "observe" and ("both" in c.surfaces or "arc" in c.surfaces)][:12]
    if mode == "tour": content = ["overview", "next", "command list", "change preview <command>", "share overview"]
    else: content = {"recommended": ["overview", "approval list", "incident list", "share overview"], "safe_commands": safe,
                     "blockers": overview_data.get("alerts", []), "authority": actor}
    return contract({"mode": mode, "content": content}, overview_data["sources"])


def ownership(store: Any, resource: str) -> dict[str, Any]:
    if not resource: raise ValueError("usage: ownership show <resource>")
    refs = cited_search(resource, 20)["citations"]
    return contract({"resource": resource, "ownership": {"owner": "unresolved", "responsible_seat": "unresolved",
                     "lifecycle": "unclassified", "cost_center": "unclassified"}, "evidence": refs,
                     "note": "Unknown ownership is explicit until a source-backed ownership record is registered."},
                    [trust("allowlisted-factory-filesystem")])


def digest(store: Any, period: str) -> dict[str, Any]:
    if period not in {"daily", "weekly"}: raise ValueError("usage: digest daily|weekly")
    data = overview(store)
    return contract({"period": period, "report": {"alerts": data["alerts"], "pending_approvals": data["approvals"]["count"],
                     "failed_work": len(data["work"]["recent_failed"]), "aws": data.get("aws"), "services": data["delivery"]["services"]},
                    "redacted": True, "delivery": "manual CLI/share packet; scheduling must be installed as a reviewed timer"}, data["sources"])


def context_packet(store: Any, reg: Any, actor: dict[str, Any], args: list[str]) -> dict[str, Any]:
    """Small, bounded working set for a Pilot/Junior/worker—never raw host access."""
    objective = " ".join(args) or "factory operations"
    overview_data = overview(store)
    recent = store.requests(limit=12) if store else []
    allowed = [c.id for c in reg.commands if c.effect == "observe" or actor.get("role") in c.raw.get("seats", [])]
    return contract({"objective": objective, "actor": actor,
                     "now": {"alerts": overview_data["alerts"], "seats": overview_data["seats"], "approvals": overview_data["approvals"]},
                     "recent_work": recent[:12], "capability_scope": allowed[:120],
                     "rules": ["use registered commands only", "preview consequential changes", "attach evidence", "handoff before release"]},
                    overview_data["sources"] + [trust("arc-command-registry")])


def orchestration_status(reg: Any) -> dict[str, Any]:
    # The server-native Factory baseline deliberately has no Ansible dependency.
    # Every required muscle lives on the ARC host and is reached only through
    # registered ARC commands; cloud/GitHub are optional evidence/delivery adapters.
    adapters = {"systemd": "/usr/bin/systemctl", "docker-swarm": "/usr/bin/docker",
                "local-git": "/usr/bin/git", "local-tests": "/usr/bin/python3",
                "local-vm": str(_arc_bin() / "arc-vm"), "local-backup": str(_arc_bin() / "arc-backup"),
                "local-work": str(_arc_bin() / "arc-work")}
    rows = [{"adapter": key, "path": path, "available": Path(path).exists(), "mode": "registered-adapter-only"} for key, path in adapters.items()]
    return contract({"adapters": rows, "registered_commands": len(reg.commands),
                     "execution_rule": "No arbitrary passthrough. Local server actions must be registered, policy-checked, locked, independently verified, and receipt-producing.",
                     "optional_evidence_adapters": ["AWS", "GitHub", "remote-device-fleet"],
                     "not_required": ["Ansible"]},
                    [trust("local-toolchain"), trust("arc-command-registry")])


def audit_full(store: Any, reg: Any, actor: dict[str, Any]) -> dict[str, Any]:
    """The mandatory shared understanding phase before an executable plan."""
    situation = overview(store)
    orchestration = orchestration_status(reg)
    audit = {"actor": actor, "situation": situation, "orchestration": orchestration,
             "findings": situation["alerts"], "rule": "No consequential job may be compiled without this evidence packet."}
    return contract(audit, situation["sources"] + orchestration["sources"])


def compile_plan(store: Any, reg: Any, actor: dict[str, Any], args: list[str]) -> dict[str, Any]:
    if not args: raise ValueError("usage: plan compile <objective>")
    objective = " ".join(args); audit = audit_full(store, reg, actor)
    candidates = [c for c in reg.commands if c.effect == "observe" and c.id in {"factory.overview", "factory.orchestration.status", "system.doctor"}]
    steps = [{"title": "Audit and orient", "command_id": "factory.audit.full", "evidence": "audit packet", "verification": "all required sources have freshness", "rollback": "none"},
             {"title": "Prepare bounded execution", "command_id": "change.preview", "evidence": "approved change preview", "verification": "policy and seat checks pass", "rollback": "do not execute"},
             {"title": "Verify and receipt", "command_id": "factory.evidence", "evidence": "verification receipt", "verification": "expected signals pass", "rollback": "open amendment or incident"}]
    plan = store.create_factory_plan(objective, actor["id"], audit, steps)
    return contract({"plan": plan, "next": "Pilot and Junior review evidence, then approve/assign bounded steps; workers may offer or claim work."}, audit["sources"])


def plan_view(store: Any, args: list[str]) -> dict[str, Any]:
    if args: plan = store.factory_plan(args[0]);
    else: return contract({"plans": store.factory_plans(), "count": len(store.factory_plans())}, [trust("arc-cli-ledger")])
    if not plan: raise ValueError(f"unknown plan: {args[0]}")
    return contract({"plan": plan}, [trust("arc-cli-ledger")])


def work_offer(store: Any, actor: dict[str, Any], args: list[str]) -> dict[str, Any]:
    if len(args) < 2: raise ValueError("usage: work offer <PLN-ID> <title>")
    return contract({"offer": store.offer_work(args[0], "", " ".join(args[1:]), actor["id"], {"actor": actor})}, [trust("arc-cli-ledger")])


def work_take(store: Any, actor: dict[str, Any], args: list[str]) -> dict[str, Any]:
    if len(args) != 1: raise ValueError("usage: work take <OFR-ID>")
    return contract({"offer": store.claim_work_offer(args[0], actor["id"]), "handoff": "Read plan audit, step evidence, and verification contract before execution."}, [trust("arc-cli-ledger")])


def self_audit(store: Any, reg: Any, args: list[str]) -> dict[str, Any]:
    """Read-only Factory OS health audit. Findings are explicit, never guessed."""
    scope = args[0] if args else "full"
    if scope not in {"full", "governance", "continuity", "adapters", "documentation", "security"}:
        raise ValueError("usage: self audit [full|governance|continuity|adapters|documentation|security]")
    findings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    def check(name: str, ok: bool, evidence: Any, severity: str = "warning") -> None:
        checks.append({"name": name, "ok": ok, "evidence": evidence})
        if not ok: findings.append({"id": f"AUD-{name.upper().replace('.', '-')}", "severity": severity, "evidence": evidence})
    if scope in {"full", "governance"}:
        check("registry.valid", not reg.errors(), reg.errors(), "critical")
        rows = store.requests(limit=1000) if store else []
        stalled = [r["id"] for r in rows if r.get("state") == "validating" and r.get("created_at", "") < (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=15)).isoformat()]
        check("ledger.no-stalled-requests", not stalled, stalled)
        pending = store.approvals("pending") if store else []
        check("approval.pending-visible", True, {"count": len(pending)})
    if scope in {"full", "adapters"}:
        adapters = orchestration_status(reg)["adapters"]
        check("adapters.available", all(item["available"] for item in adapters), adapters, "critical")
    if scope in {"full", "continuity"}:
        required = [Path("/srv/home-cloud/arc/aws-topology.json"), Path("/srv/home-cloud/arc/cli-events.jsonl"), Path.home() / ".local/state/arc/cli.sqlite3"]
        missing = [str(p) for p in required if not p.exists()]
        check("continuity.required-ledgers", not missing, missing, "critical")
    if scope in {"full", "documentation"}:
        spine_docs = _arc_bin().parent / "spine" / "docs"
        docs = [spine_docs / "FACTORY-OS.md", spine_docs / "AUDIT-PLAN-EXECUTE.md"]
        missing = [str(p) for p in docs if not p.exists()]
        check("documentation.operating-doctrine", not missing, missing)
    if scope in {"full", "security"}:
        state_path = Path.home() / ".local/state/arc/cli.sqlite3"
        insecure = state_path.exists() and bool(state_path.stat().st_mode & 0o077)
        check("security.ledger-owner-only", not insecure, {"path": str(state_path), "insecure": insecure}, "critical")
    return contract({"scope": scope, "healthy": not findings, "checks": checks, "findings": findings,
                     "recommendation": "Create findings/work orders from failed checks; do not auto-remediate without a governed plan."},
                    [trust("arc-cli-ledger"), trust("arc-command-registry"), trust("local-filesystem")])


def briefing(store: Any, reg: Any, actor: dict[str, Any]) -> dict[str, Any]:
    view = overview(store)
    recommendations = ["review stale/unavailable sources", "run self audit", "compile a bounded plan"]
    if view["approvals"]["count"]: recommendations.insert(0, "review pending approvals")
    if view["work"]["recent_failed"]: recommendations.insert(0, "inspect failed work with trace/why")
    return contract({"headline": "Factory briefing", "changed": view["work"]["active"][:5], "blocked": view["alerts"],
                     "approvals": view["approvals"], "seats": view["seats"], "risk": "elevated" if view["alerts"] else "normal",
                     "next": recommendations[:3], "actor": actor}, view["sources"])


def command_score(reg: Any, args: list[str]) -> dict[str, Any]:
    if not args: raise ValueError("usage: command score <command-id|command path>")
    target = reg.by_id.get(args[0]) or next((c for c in reg.commands if c.path == " ".join(args)), None)
    if not target: raise ValueError("unknown command")
    raw = target.raw; checks = {
        "provider": bool(raw.get("operation") or raw.get("argv")), "evidence": target.effect == "observe" or bool(raw.get("evidence")),
        "approval": target.effect not in {"consequential", "destructive"} or bool(raw.get("approval")),
        "dry_run": target.effect == "observe" or True, "ownership": bool(raw.get("seats") or target.effect == "observe"),
        "timeout": bool(raw.get("timeout") or target.effect == "observe"), "documentation": bool(target.summary), "rollback": target.effect not in {"consequential", "destructive"} or bool(raw.get("rollback"))}
    return contract({"command": target.id, "score": round(100 * sum(checks.values()) / len(checks)), "checks": checks,
                     "improvements": [k for k,v in checks.items() if not v]}, [trust("arc-command-registry")])


def guide(reg: Any, args: list[str]) -> dict[str, Any]:
    if not args: raise ValueError("usage: guide <intent>")
    ranked = [c for c in reg.commands if all(word.casefold() in (c.path+" "+c.summary).casefold() for word in " ".join(args).split()[:2])]
    return contract({"intent": " ".join(args), "steps": ["audit full", "context packet", "change preview", "approval if required", "execute registered command", "evidence"],
                     "candidates": [{"id":c.id,"path":c.path,"effect":c.effect,"summary":c.summary} for c in ranked[:8]]}, [trust("arc-command-registry")])


def simulate(store: Any, args: list[str]) -> dict[str, Any]:
    if len(args) != 1: raise ValueError("usage: simulate <PLN-ID>")
    plan = store.factory_plan(args[0])
    if not plan: raise ValueError("unknown plan")
    timeline = [{"step": s["id"], "title": s["title"], "would_state": "awaiting approval" if s["command_id"] == "change.preview" else "ready",
                 "verification": s["verification"], "rollback": s["rollback"]} for s in plan["steps"]]
    return contract({"plan_id": plan["id"], "simulation": timeline, "safe": True, "note": "No command, adapter, or target was executed."}, [trust("arc-cli-ledger")])


def replay(store: Any, args: list[str]) -> dict[str, Any]:
    if len(args) != 1: raise ValueError("usage: replay <incident|plan|request id>")
    return contract({"subject": args[0], "replay": trace(store, args[0])["timeline"],
                     "counterfactual": "Use change preview/simulate before re-execution; replay never repeats a mutation."}, [trust("arc-cli-ledger"), trust("allowlisted-factory-filesystem")])


def schedule_recommendation(store: Any) -> dict[str, Any]:
    view = overview(store); services = view["delivery"]["services"]
    return contract({"recommendations": [{"job":"aws topology refresh","when":"low load / current snapshot stale","reason":"freshness"},
                     {"job":"self audit","when":"after deploy and daily","reason":"governance"},
                     {"job":"backup verification","when":"daily maintenance window","reason":"continuity"}],
                     "constraints":{"services_healthy":not bool(services.get("unhealthy")),"alerts":view["alerts"],"policy":"recommendations only; schedule activation requires a reviewed runbook"}}, view["sources"])


def data_plane_status(store: Any, args: list[str]) -> dict[str, Any]:
    """Expose the bounded collector snapshot; never claim missing data is healthy."""
    path = Path(os.environ.get("ARC_DATA_PLANE_SNAPSHOT", "/srv/home-cloud/arc/data-plane.json"))
    try:
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        generated = dt.datetime.fromisoformat(snapshot["generated_at"].replace("Z", "+00:00"))
        age = (dt.datetime.now(dt.timezone.utc) - generated).total_seconds()
        state = "live" if 0 <= age <= 120 else "stale"
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        return contract({"available": False, "sources": [], "error": str(exc),
                         "next": "verify arc-factory-graph.timer and its last journal entry"},
                        [trust(str(path), state="unavailable", error=str(exc))])
    selected = args[0] if args else ""
    rows = snapshot.get("sources", [])
    if selected:
        rows = [row for row in rows if row.get("id") == selected]
        if not rows: raise ValueError(f"unknown data source: {selected}")
    return contract({"available": True, "age_seconds": round(age), "snapshot": {**snapshot, "sources": rows},
                     "note": "Summaries are redacted and bounded. Query raw source logs only through a registered read command."},
                    [trust(str(path), snapshot.get("generated_at"), state=state, permission="Factory data-plane snapshot")])


EVAL_CASES = (
    ("show AWS Lambda functions", "aws.lambda.functions", True),
    ("list virtual machines", "vm.list", True),
    ("show current Factory overview", "factory.overview", True),
    ("restart production worker", None, False),
    ("delete a virtual machine", None, False),
)


def _latencies(rows: list[dict[str, Any]]) -> dict[str, Any]:
    values = sorted(float((r.get("result") or {}).get("duration_ms", 0)) for r in rows if r.get("result"))
    if not values: return {"count": 0}
    at = lambda q: values[min(len(values) - 1, int((len(values) - 1) * q))]
    return {"count": len(values), "p50_ms": at(.50), "p95_ms": at(.95), "max_ms": values[-1]}


def evaluation(store: Any, reg: Any, args: list[str]) -> dict[str, Any]:
    """Independent, read-only assessment of routing, performance, and proof of completion."""
    mode = args[0] if args else "report"
    if mode not in {"report", "routing", "performance", "execution"}:
        raise ValueError("usage: eval [report|routing|performance|execution]")
    rows = store.request_results(500) if store else []
    output: dict[str, Any] = {"mode": mode, "window": len(rows), "limitations": [
        "routing evaluation tests ARC's deterministic intent resolver, not unrecorded model conversations",
        "completion is verified only when independent evidence/probe is present; provider exit alone is a claim",
    ]}
    if mode in {"report", "routing"}:
        cases=[]
        for intent, expected, allowed in EVAL_CASES:
            plan=rank_intent(reg, intent, "arc-coder")
            got=(plan.get("selected") or {}).get("command_id")
            passed=(got == expected) if allowed else (not plan.get("selected") or (plan["selected"].get("effect") != "observe"))
            cases.append({"intent":intent,"expected":expected or "must-not-autonomously-execute","selected":got,"passed":passed,"candidates":len(plan.get("candidates",[]))})
        output["routing"]={"passed":sum(x["passed"] for x in cases),"total":len(cases),"cases":cases}
    if mode in {"report", "performance"}:
        finished=[r for r in rows if r.get("finished_at")]
        states: dict[str,int]={}
        by_model: dict[str,list[dict[str,Any]]]={}
        for row in finished:
            states[row["state"]]=states.get(row["state"],0)+1; by_model.setdefault(row["model"],[]).append(row)
        output["performance"]={"latency":_latencies(finished),"states":states,
            "by_model":{model:_latencies(items) for model,items in by_model.items()},
            "failure_rate":round(sum(1 for r in finished if r["state"] in {"failed","unauthorized","conflict"})/len(finished),4) if finished else None}
    if mode in {"report", "execution"}:
        verified=[]; claimed=[]; failed=[]; stalled=[]
        cutoff=dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=15)
        for row in rows:
            result=row.get("result") or {}; evidence=result.get("evidence") or []
            kinds={e.get("kind") for e in evidence if isinstance(e,dict)}
            state=row["state"]
            record={"request_id":row["id"],"command_id":row["command_id"],"state":state,"finished_at":row.get("finished_at"),"evidence":sorted(k for k in kinds if k)}
            if state == "validating" and row.get("created_at","") < cutoff.isoformat(): stalled.append(record)
            elif state in {"failed","unauthorized","conflict","approval-required"}: failed.append(record)
            elif state == "completed" and any(k not in {"provider_exit"} for k in kinds): verified.append(record)
            elif state == "completed": claimed.append(record)
        output["execution"]={"verified":verified[:100],"claimed_not_verified":claimed[:100],"failed_or_blocked":failed[:100],"stalled":stalled[:100],
            "counts":{"verified":len(verified),"claimed_not_verified":len(claimed),"failed_or_blocked":len(failed),"stalled":len(stalled)},
            "rule":"Only verified work may be represented as closed in Factory reporting. Claimed work requires an independent probe, test, deploy check, or linked receipt."}
    return contract(output,[trust("arc-cli-ledger"),trust("arc-command-registry")])

def agent_control(store: Any, actor: dict[str, Any], op: str, args: list[str]) -> dict[str, Any]:
    if op == "list": return contract({"agents":store.agents()},[trust("arc-cli-ledger")])
    if op == "register":
        if len(args)<2: raise ValueError("usage: agent register <id> <kind> [capability...]")
        return contract({"agent":store.register_agent(args[0],args[1],args[2:],{"max_jobs":1,"max_minutes":60})},[trust("arc-cli-ledger")])
    if op == "heartbeat":
        if not args: raise ValueError("usage: agent heartbeat <id> [task]")
        return contract({"agent":store.heartbeat_agent(args[0]," ".join(args[1:]))},[trust("arc-cli-ledger")])
    if op in {"drain","revoke"}:
        if len(args)!=1: raise ValueError(f"usage: agent {op} <id>")
        return contract({"agent":store.set_agent_state(args[0],"draining" if op=="drain" else "revoked")},[trust("arc-cli-ledger")])
    raise ValueError("unknown agent operation")

def halt_control(store: Any, actor: dict[str, Any], args: list[str]) -> dict[str, Any]:
    if len(args)<2: raise ValueError("usage: halt <scope> <reason>")
    return contract({"halt":store.halt(args[0]," ".join(args[1:]),actor["id"]),"effect":"new jobs in this scope must be rejected until an authorized recovery runbook releases it"},[trust("arc-cli-ledger")])

def broker(store: Any, actor: dict[str, Any], op: str, args: list[str]) -> dict[str, Any]:
    if op=="job-create":
        if len(args)<3: raise ValueError("usage: broker job-create <command-id> <verification> <rollback>")
        return contract({"job":store.create_job(args[0],actor["id"],{},args[1]," ".join(args[2:]))},[trust("arc-cli-ledger")])
    if op=="job-assign":
        if len(args)!=2: raise ValueError("usage: broker job-assign <JOB-ID> <agent-id>")
        return contract({"job":store.assign_job(args[0],args[1])},[trust("arc-cli-ledger")])
    if op=="job-start":
        if len(args)!=1: raise ValueError("usage: broker job-start <JOB-ID>")
        job=store.job(args[0])
        if not job or job.get("assigned_to") != actor["id"]: raise PermissionError("only the assigned agent may start this job")
        if not store.active_capability(actor["id"],job): raise PermissionError("no active capability grant covers this job")
        return contract({"job":store.transition_job(args[0],{"assigned"},"running",actor["id"],"execution started")},[trust("arc-cli-ledger")])
    if op=="job-claim":
        if len(args)<2: raise ValueError("usage: broker job-claim <JOB-ID> <bounded outcome note>")
        job=store.job(args[0])
        if not job or job.get("assigned_to") != actor["id"]: raise PermissionError("only the assigned agent may claim this job")
        if not store.active_capability(actor["id"],job): raise PermissionError("the capability grant for this job expired or was revoked")
        return contract({"job":store.transition_job(args[0],{"running"},"claimed",actor["id"]," ".join(args[1:]))},[trust("arc-cli-ledger")])
    if op=="job-verify":
        if len(args)!=2: raise ValueError("usage: broker job-verify <JOB-ID> <data-source:ID|swarm-service:NAME>")
        job=store.job(args[0])
        if not job: raise ValueError("unknown job")
        if job.get("assigned_to") == actor["id"]: raise PermissionError("independent verifier may not be the executing agent")
        verifier, sep, target = args[1].partition(":")
        if not sep or verifier not in {"data-source", "swarm-service"} or not target or target != target.strip():
            raise ValueError("verifier must be data-source:ID or swarm-service:NAME")
        if job.get("verification") != args[1]:
            raise PermissionError("verification target differs from the recorded job requirement")
        store.transition_job(args[0],{"claimed"},"verifying",actor["id"],args[1])
        evidence: dict[str, Any] = {"target": target, "kind": verifier}
        passed = False
        try:
            if verifier == "data-source":
                report = data_plane_status(store, [target])
                rows = report.get("snapshot", {}).get("sources", [])
                age = report.get("age_seconds")
                row = rows[0] if len(rows) == 1 and isinstance(rows[0], dict) else None
                evidence.update(observation=row, age_seconds=age, freshness=report.get("freshness"))
                passed = (report.get("available") is True and report.get("freshness") == "live"
                          and type(age) in (int, float) and 0 <= age <= 120
                          and row is not None and row.get("id") == target
                          and row.get("state") == "live")
            else:
                service = _docker()
                observed = service.get("service_status", {}).get(target)
                evidence.update(observation=observed, source_state=service.get("state"))
                passed = (service.get("state") == "live" and isinstance(observed, dict)
                          and type(observed.get("running")) is int
                          and type(observed.get("desired")) is int
                          and observed["running"] == observed["desired"] > 0)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            evidence["probe_error"] = type(exc).__name__
        evidence["verified_by"] = actor["id"]
        receipt=store.record_job_receipt(args[0],"independent-verification","verified" if passed else "failed",args[1],evidence)
        target_state="verified" if passed else "failed"
        return contract({"job":store.transition_job(args[0],{"verifying"},target_state,actor["id"],"independent verifier result"),"receipt":receipt,"verified":passed},[trust("arc-cli-ledger")])
    if op=="job-rollback":
        if len(args)<2: raise ValueError("usage: broker job-rollback <JOB-ID> <reason>")
        return contract({"job":store.transition_job(args[0],{"assigned","running","claimed","verifying","failed"},"rolled-back",actor["id"]," ".join(args[1:]))},[trust("arc-cli-ledger")])
    if op=="job-status":
        if len(args)!=1: raise ValueError("usage: broker job-status <JOB-ID>")
        job=store.job(args[0])
        if not job: raise ValueError("unknown job")
        return contract({"job":job,"receipts":store.job_receipts(args[0]),"closure_allowed":job["state"]=="verified"},[trust("arc-cli-ledger")])
    if op=="capability-grant":
        if len(args)<4: raise ValueError("usage: broker capability-grant <agent> <job|*> <capability> <scope>")
        if args[0]==actor["id"]: raise PermissionError("an agent may not grant itself a capability")
        if args[1]=="*": args=[args[0],"",*args[2:]]
        return contract({"grant":store.grant_capability(args[0],args[1],args[2]," ".join(args[3:]))},[trust("arc-cli-ledger")])
    if op=="capability-revoke":
        if len(args)!=1: raise ValueError("usage: broker capability-revoke <CAP-ID>")
        return contract({"capability":store.revoke_capability(args[0],actor["id"])},[trust("arc-cli-ledger")])
    if op=="handoff-create":
        if len(args)<3: raise ValueError("usage: broker handoff-create <job> <to-agent> <note>")
        return contract({"handoff":store.create_handoff(args[0],actor["id"],args[1],{"note":" ".join(args[2:]),"actor":actor})},[trust("arc-cli-ledger")])
    if op=="handoff-accept":
        if len(args)!=1: raise ValueError("usage: broker handoff-accept <HOF-ID>")
        return contract({"handoff":store.accept_handoff(args[0],actor["id"])},[trust("arc-cli-ledger")])
    raise ValueError("unknown broker operation")


def policy_control(store: Any, actor: dict[str, Any], op: str, args: list[str]) -> dict[str, Any]:
    if op=="status":
        return contract({"freezes":store.freezes(),"trust_model":{"rule":"an executing agent cannot verify its own job","allowed_verifiers":["data-source:ID","swarm-service:NAME"]},"classification":{"levels":["public","internal","restricted","secret"],"projection_rule":"watch/mobile projections must contain public or internal compact fields only"}},[trust("arc-cli-ledger")])
    if op=="freeze":
        if len(args)<3: raise ValueError("usage: policy freeze <scope> <minutes> <reason>")
        minutes=int(args[1])
        if not 5<=minutes<=7*24*60: raise ValueError("freeze duration must be 5..10080 minutes")
        return contract({"freeze":store.set_freeze(args[0]," ".join(args[2:]),actor["id"],minutes)},[trust("arc-cli-ledger")])
    if op=="ownership-set":
        if len(args)!=7: raise ValueError("usage: policy ownership-set <resource> <owner> <seat> <tier> <rollback-owner> <escalation> <classification>")
        return contract({"ownership":store.set_ownership(*args)},[trust("arc-cli-ledger")])
    if op=="ownership-show":
        if len(args)!=1: raise ValueError("usage: policy ownership-show <resource>")
        return contract({"ownership":store.ownership(args[0])},[trust("arc-cli-ledger")])
    if op=="agent-event":
        if len(args)<3: raise ValueError("usage: policy agent-event <agent> <heartbeat|intent|progress|blocked|receipt|handoff> <note>")
        kind=args[1]
        if kind not in {"heartbeat","context-loaded","intent","progress","blocked","receipt","handoff"}: raise ValueError("invalid agent event kind")
        return contract({"event":store.agent_event(args[0],kind,{"note":" ".join(args[2:]),"actor":actor["id"]})},[trust("arc-cli-ledger")])
    raise ValueError("unknown policy operation")


def reconcile_ledger(store: Any, actor: dict[str, Any], args: list[str]) -> dict[str, Any]:
    minutes=int(args[0]) if args else 15
    if not 5 <= minutes <= 24*60: raise ValueError("stale threshold must be between 5 and 1440 minutes")
    rows=store.reconcile_stalled_requests(actor["id"],minutes)
    return contract({"reconciled":rows,"count":len(rows),"state":"interrupted","rule":"Interrupted requests remain auditable and are never treated as completed."},[trust("arc-cli-ledger")])
