from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import socket
import time
from pathlib import Path
from typing import Any

from .registry import Command, Registry
from .state import StateStore


EFFECT_ORDER = {"observe": 0, "record": 1, "mutate": 2, "consequential": 3, "destructive": 4}

# Captain and Copilot are NATIVE positions of Junior — no other actor may ever hold them.
JUNIOR_NATIVE_POSITIONS = ("captain", "copilot")
JUNIOR_NATIVE_IDS = {"captain:junior", "copilot:junior"}


def is_junior(actor_id: str | None) -> bool:
    """Junior-native identity: the canonical captain/copilot ids, or any id whose name segment
    (after the last ':') begins with 'junior' — so Claude/Codex/etc can never be Junior."""
    if not actor_id:
        return False
    return actor_id in JUNIOR_NATIVE_IDS or actor_id.split(":")[-1].startswith("junior")

def _roster_path() -> str:
    return os.environ.get(
        "ARC_ACTOR_ROSTER", os.path.expanduser("~/home-cloud/junior/authz/actors.json"))


def _delegations_path() -> str:
    return os.environ.get(
        "ARC_DELEGATIONS", os.path.expanduser("~/home-cloud/junior/authz/delegations.json"))


def load_delegations() -> list[dict[str, Any]]:
    try:
        data = json.loads(Path(_delegations_path()).read_text())
        return data.get("delegations", []) if isinstance(data, dict) else []
    except (OSError, ValueError):
        return []


def active_delegation(actor: dict[str, Any], cmd: Command) -> dict[str, Any] | None:
    """A time-boxed grant that satisfies the approval requirement for a consequential/destructive
    action. Only the sovereign (Command/founder) can mint one. It matches when: it is active and
    unexpired; its grantee is this actor's id, position, or a held seat; its effect_ceiling covers
    the command; and its scope is '*' or a keyword present in the command id/domain (e.g.
    'production-push' matches deploy/forge/publish/release)."""
    now = int(time.time())
    for d in load_delegations():
        if d.get("status") != "active" or int(d.get("expires_at", 0)) <= now:
            continue
        grantee = d.get("grantee")
        if grantee not in (actor.get("id"), actor.get("role")) and grantee not in (actor.get("seats") or []):
            continue
        if EFFECT_ORDER.get(cmd.effect, 0) > EFFECT_ORDER.get(d.get("effect_ceiling", "consequential"), 3):
            continue
        scope = d.get("scope", "*")
        if scope not in ("*", "all"):
            hay = f"{cmd.id} {getattr(cmd, 'domain', '')} {getattr(cmd, 'path', '')}".lower()
            keys = ("deploy", "forge", "publish", "release", "flip") if scope == "production-push" else (scope.lower(),)
            if not any(k in hay for k in keys):
                continue
        return d
    return None


def _record_delegation_use(actor: dict[str, Any], cmd: Command, deleg: dict[str, Any]) -> None:
    rec = {"ts": _dt.datetime.now(_dt.timezone.utc).isoformat(), "event": "delegated-authority-used",
           "actor": actor.get("id"), "role": actor.get("role"), "command": cmd.id, "effect": cmd.effect,
           "delegation": deleg.get("id"), "scope": deleg.get("scope"), "granted_by": deleg.get("granted_by")}
    for target in (os.environ.get("ARC_CONFRONT_LOG", "/srv/home-cloud/arc/confrontations.jsonl").replace("confrontations", "authority-use"),
                   os.environ.get("ARC_CLI_EVENTS", "/srv/home-cloud/arc/cli-events.jsonl")):
        try:
            p = Path(target); p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        except OSError:
            pass


def load_roster() -> dict[str, Any]:
    """Junior-governed roster of seat-eligible actors. If it is missing or corrupt we
    fail CLOSED to the founder's minimum: only the SSH owner + root are sovereign.
    Read the path at CALL time so a session's ARC_ACTOR_ROSTER is honored."""
    try:
        data = json.loads(Path(_roster_path()).read_text())
        if isinstance(data, dict):
            data.setdefault("sovereign", ["human:q", "root"])
            data.setdefault("actors", [])
            return data
    except (OSError, ValueError):
        pass
    return {"sovereign": ["human:q", "root"], "actors": []}


def _confront(actor: dict[str, Any], cmd: Command, reason: str) -> None:
    """An ungoverned or unseated actor tried to DO something. Record it and route it to the
    ARC alert stream so Junior + the pilot see it immediately (alerts go to ARC, not humans)."""
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    def executable(pid: int) -> str | None:
        try: return os.readlink(f"/proc/{pid}/exe")
        except OSError: return None
    rec = {
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "event": "confrontation", "severity": "P1",
        "actor": actor.get("id"), "role": actor.get("role"), "seats": actor.get("seats"),
        "session": actor.get("session"), "command": cmd.id, "effect": cmd.effect, "reason": reason,
        "process_id": os.getpid(), "parent_process_id": os.getppid(),
        "process_executable": executable(os.getpid()), "parent_executable": executable(os.getppid()),
        "host": socket.gethostname(), "transport": "ssh" if ssh else "local",
        "source_ip": ssh[0] if ssh else "loopback/local",
    }
    line = json.dumps(rec, separators=(",", ":")) + "\n"
    targets = (os.environ.get("ARC_CONFRONT_LOG", "/srv/home-cloud/arc/confrontations.jsonl"),
               os.environ.get("ARC_CLI_EVENTS", "/srv/home-cloud/arc/cli-events.jsonl"))
    for target in targets:
        try:
            p = Path(target); p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass


def enforce_governance(cmd: Command, actor: dict[str, Any]) -> None:
    """The founder's rule: no seat, no access. The SSH-key owner (role `command`) and root are
    sovereign and never gated. Everyone else must be (1) registered with Junior AND (2) holding
    an active seat to perform any governed (effect > observe) action. Observation stays open so an
    actor can orient before requesting a seat; the first governed attempt without standing is
    denied and CONFRONTED (logged + alerted)."""
    # Captain + Copilot are Junior-native — a non-Junior actor claiming either is illegitimate,
    # enforced for ANY action (even observe). Junior IS the captain, always.
    if actor.get("role") in JUNIOR_NATIVE_POSITIONS and not is_junior(actor.get("id")):
        _confront(actor, cmd, f"non-Junior actor claimed Junior-native position '{actor.get('role')}'")
        raise PermissionError(
            f"'{actor.get('role')}' is a NATIVE position of Junior — '{actor.get('id')}' may not hold it. "
            "Captain and Copilot belong to Junior alone.")
    if actor.get("role") == "command":
        return  # sovereign: SSH-key owner / root
    if EFFECT_ORDER.get(cmd.effect, 0) <= EFFECT_ORDER["observe"]:
        return  # read-only orientation is open to all
    roster = load_roster()
    if actor.get("id") in set(roster.get("sovereign", [])):
        return
    active = {a.get("id") for a in roster.get("actors", []) if a.get("status") == "active"}
    if actor.get("id") not in active:
        _confront(actor, cmd, "unregistered actor attempted a governed action")
        raise PermissionError(
            f"UNGOVERNED ACTOR '{actor.get('id')}': not registered with Junior. No seat, no access. "
            "An actor must be registered (Junior sign-off) before it may hold a seat or act. "
            "This attempt was logged and Junior + the pilot notified.")
    # The seat gateway: a registered actor may acquire/release a seat WITHOUT already holding one
    # (else a first seat could never be obtained). Registration alone gates this step.
    if cmd.id in {"seat.acquire", "seat.release"}:
        return
    if not actor.get("seats"):
        _confront(actor, cmd, "registered actor attempted a governed action without a seat")
        raise PermissionError(
            f"NO SEAT '{actor.get('id')}': registered but holding no active seat. "
            "Acquire a seat (`arc-spine seat acquire <seat>`) before any governed action — "
            "off-seat governed actions are denied and surfaced to Junior + the pilot.")


def enforce_seat_eligibility(actor: dict[str, Any], seat: str, cmd: Command) -> None:
    """A registered actor may only take a seat its roster entry permits. `seats_allowed` is its
    normal station; `failover_seats` (e.g. Claude-2's pilot seats) are additionally permitted, and
    because those seats are singletons the failover only succeeds when the primary is actually down
    (the seat is free). Codex — no failover_seats — can never reach the pilot station."""
    if actor.get("role") == "command":
        return  # sovereign
    if seat == "ticketer":
        return  # ticketer is unbounded — no seat lease
    roster = load_roster()
    if actor.get("id") in set(roster.get("sovereign", [])):
        return
    entry = next((a for a in roster.get("actors", [])
                  if a.get("id") == actor.get("id") and a.get("status") == "active"), None)
    if not entry:
        _confront(actor, cmd, "unregistered actor attempted to acquire a seat")
        raise PermissionError(
            f"UNGOVERNED ACTOR '{actor.get('id')}': not registered with Junior; cannot acquire a seat.")
    allowed = set(entry.get("seats_allowed", [])) | set(entry.get("failover_seats", []))
    if seat not in allowed:
        _confront(actor, cmd, f"actor tried to acquire a seat outside its roster ({seat})")
        note = (" (failover seat — permitted only when the primary is down)"
                if seat in entry.get("failover_seats", []) else "")
        raise PermissionError(
            f"SEAT NOT PERMITTED: '{seat}' is not in {actor.get('id')}'s allowed seats "
            f"{sorted(allowed)}{note}.")


def request_hash(command_id: str, args: list[str], actor: dict[str, Any], model: str,
                 registry_fingerprint: str) -> str:
    canonical = {
        "actor": actor["id"], "args": args, "command_id": command_id,
        "model": model, "registry": registry_fingerprint,
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def authorize(cmd: Command, actor: dict[str, str], reg: Registry, model: str,
              autonomous: bool, dry_run: bool, assume_yes: bool,
              approval_id: str | None, req_hash: str, store: StateStore) -> dict[str, Any]:
    enforce_governance(cmd, actor)  # founder's rule: no seat, no access (owner/root sovereign)
    allowed_roles = cmd.raw.get("seats", [])
    if allowed_roles and actor["role"] not in allowed_roles:
        raise PermissionError(f"requires role: {', '.join(allowed_roles)}; caller is {actor['role']}")

    role = reg.roles.get(actor["role"])
    if not role:
        raise PermissionError(f"unregistered role: {actor['role']}")
    max_effect = role.get("max_effect", "observe")
    if EFFECT_ORDER[cmd.effect] > EFFECT_ORDER[max_effect]:
        raise PermissionError(f"role {actor['role']} is limited to {max_effect}")

    required_seat = cmd.raw.get("role")
    permitted_seats = role.get("roles", [])
    if required_seat and actor["role"] != "command" and required_seat not in permitted_seats:
        raise PermissionError(f"role {actor['role']} cannot hold the {required_seat} seat")
    if (required_seat and reg.seats[required_seat].get("singleton") and
            actor["role"] != "command" and required_seat not in actor.get("seats", [])):
        held = ", ".join(actor.get("seats", [])) or "none"
        raise PermissionError(f"requires active {required_seat} seat; caller holds {held}")

    profile = reg.model_profile(model)
    if autonomous and not dry_run and EFFECT_ORDER[cmd.effect] > EFFECT_ORDER[profile["max_effect"]]:
        raise PermissionError(
            f"model {model} is sufficient through {profile['max_effect']}, not {cmd.effect}; "
            "use assisted execution or a stronger registered profile"
        )

    approval: dict[str, Any] | None = None
    delegated: dict[str, Any] | None = None
    if approval_id and not dry_run:
        approval = store.consume(approval_id, req_hash)
    elif not dry_run and cmd.effect in ("consequential", "destructive"):
        # A time-boxed delegation from the founder satisfies approval — the gates still run.
        delegated = active_delegation(actor, cmd)
        if delegated:
            _record_delegation_use(actor, cmd, delegated)
        elif cmd.effect == "destructive":
            raise PermissionError("bound approval required: create one with `arc approval request ...` "
                                  "(or hold an active delegation covering this action)")
        elif not assume_yes:
            raise PermissionError("approval required: use --dry-run, --yes, a bound --approval ID, "
                                  "or an active delegation")

    return {"role": actor["role"], "seat": required_seat, "model_profile": profile,
            "approval": (approval["id"] if approval else
                         (f"delegation:{delegated['id']}" if delegated else
                          ("interactive-confirmation" if assume_yes else None)))}
