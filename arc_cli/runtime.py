from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .procenv import DOCKER_ENV, child_env
from .registry import Command, Registry
from .planner import rank_intent
from .policy import authorize, request_hash
from .state import LockConflict, StateStore
from .library import library_builtin
from .factory import agent_control as factory_agent_control, audit_full as factory_audit_full, briefing as factory_briefing, broker as factory_broker, change_preview, cited_search, command_score as factory_command_score, compile_plan as factory_compile_plan, context_packet as factory_context_packet, data_plane_status as factory_data_plane_status, digest as factory_digest, evaluation as factory_evaluation, evidence as factory_evidence, guide as factory_guide, halt_control as factory_halt_control, impact as factory_impact, incident as factory_incident, onboarding as factory_onboarding, orchestration_status as factory_orchestration_status, overview as factory_overview, ownership as factory_ownership, palette as factory_palette, plan_view as factory_plan_view, policy_control as factory_policy_control, policy_test as factory_policy_test, reconcile_ledger as factory_reconcile_ledger, replay as factory_replay, schedule_recommendation as factory_schedule_recommendation, self_audit as factory_self_audit, share as factory_share, simulate as factory_simulate, trace as factory_trace, why as factory_why, work_offer as factory_work_offer, work_take as factory_work_take
from .privlog import append_jsonl, error_text


def _active_seats(actor_id: str) -> list[str]:
    root = Path(os.environ.get("ARC_SEATS_DIR", "/srv/home-cloud/arc/seats"))
    held = []
    for seat in ("executor", "planner", "theorist", "worker-1", "worker-2", "worker-3"):
        record = root / f"{seat}.seat" / "holder"
        try:
            values = dict(line.split("=", 1) for line in record.read_text().splitlines() if "=" in line)
            if values.get("holder") == actor_id and int(values.get("expires", "0")) > int(time.time()):
                held.append(seat)
                if seat.startswith("worker-"):
                    held.append("worker")
        except (OSError, ValueError):
            continue
    return held


COMMAND_ACCOUNT_FILE = Path("/etc/arc/command-account")


def _os_account() -> str:
    """The account this process really runs as: from the uid, never from $USER."""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, AttributeError):
        import getpass
        return getpass.getuser()


def _command_account() -> str | None:
    """The one account that holds the sovereign command role without a session. It is named in a
    root-owned file that no other account can write; without that file no account holds it."""
    try:
        st = COMMAND_ACCOUNT_FILE.lstat()
    except OSError:
        return None
    import stat as _stat
    if not _stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        return None
    name = COMMAND_ACCOUNT_FILE.read_text().strip()
    return name or None


def identity(session_token: str | None = None, store: StateStore | None = None) -> dict[str, Any]:
    user = _os_account()
    sovereign = user == _command_account()
    # Only the sovereign account may assert another identity through the environment (tests,
    # delegated tooling). For any other account these variables are ignored.
    trust_env = sovereign and os.environ.get("ARC_TRUST_ENV_IDENTITY") == "1"
    token = session_token or os.environ.get("ARC_SESSION_TOKEN")
    resolved = None
    owns_store = False
    if token:
        if store is None:
            store = StateStore(); owns_store = True
        try:
            resolved = store.resolve_session(token)
        finally:
            if owns_store: store.close()
        if not resolved:
            raise PermissionError("invalid, expired, or revoked session credential")
    actor_id = resolved["id"] if resolved else (
        os.environ.get("ARC_ACTOR", f"human:{user}") if trust_env else f"human:{user}"
    )
    role = resolved["role"] if resolved else (
        os.environ.get("ARC_ROLE", "command" if sovereign else "human") if trust_env else
        ("command" if sovereign else "human")
    )
    seats = _active_seats(actor_id)
    if trust_env and os.environ.get("ARC_SEAT"):
        seats = sorted(set(seats + [os.environ["ARC_SEAT"]]))
    return {
        "id": actor_id,
        "role": role,
        "seat": seats[0] if seats else "",
        "seats": seats,
        "session": resolved["session"] if resolved else os.environ.get("ARC_SESSION", "local"),
    }


def model_identity() -> str:
    return os.environ.get("ARC_MODEL", "arc-coder")


def expand(value: str) -> str:
    home = os.environ.get("HOME", str(Path.home()))
    vals = {
        "home": home,
        "arc_bin": os.environ.get("ARC_BIN", f"{home}/home-cloud/arc/bin"),
        "junior": os.environ.get("JUNIOR_ROOT", f"{home}/home-cloud/junior"),
        "jr_legacy": os.environ.get("JR_LEGACY", f"{home}/home-cloud/llm/jr.sh"),
        "ops": os.environ.get("OPS_ROOT", f"{home}/ops"),
        "product": os.environ.get("ARC_PRODUCT", f"{home}/repos/app"),
    }
    for key, replacement in vals.items():
        value = value.replace("{" + key + "}", replacement)
    return value


def _registry_item(rows: list[dict[str, Any]], item_id: str, kind: str) -> dict[str, Any]:
    item = next((row for row in rows if row.get("id") == item_id), None)
    if not item:
        raise ValueError(f"unknown {kind}: {item_id}")
    return item


def _bounded_path(reg: Registry, root_id: str, relative: str = ".") -> tuple[Path, dict[str, Any]]:
    root_spec = _registry_item(reg.roots, root_id, "root")
    root = Path(expand(root_spec["path"])).resolve()
    rel = Path(relative)
    if rel.is_absolute() or rel.drive or ".." in rel.parts:
        raise PermissionError("path escapes registered root")
    denied = root_spec.get("deny", [])
    if any(fnmatch.fnmatch(part.lower(), pattern.lower()) for part in rel.parts for pattern in denied):
        raise PermissionError("path matches a protected-name boundary")
    candidate = root
    for part in rel.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise PermissionError("symbolic links are outside the registered file adapter contract")
    resolved = candidate.resolve()
    try:
        rel_parts = resolved.relative_to(root).parts
    except ValueError as exc:
        raise PermissionError("path escapes registered root") from exc
    if _denied(candidate.relative_to(root).parts, root_spec):
        raise PermissionError("path matches a protected-name boundary")
    return resolved, root_spec


# Never readable through any root, whatever its own deny list says: credential and key material.
SECRET_NAMES = ("secrets", "keys", "sessions", ".ssh", ".gnupg", ".aws", ".env", ".env.*", "*.key", "*.pem",
                "*.p12", "*.pfx", "*.token", "*.session", "*.signing-key", "*.credentials", "credentials",
                "id_rsa*", "id_ecdsa*", "id_ed25519*", "*.kdbx", "audit.jsonl")


def _denied(rel_parts: tuple[str, ...], root_spec: dict[str, Any]) -> bool:
    patterns = [p.lower() for p in (*SECRET_NAMES, *root_spec.get("deny", []))]
    return any(fnmatch.fnmatch(part.lower(), pattern) for part in rel_parts for pattern in patterns)


def _text_file(path: Path, limit: int = 262_144) -> str:
    if not path.is_file():
        raise ValueError(f"not a file: {path}")
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"file exceeds bounded read limit ({limit} bytes)")
    if b"\x00" in raw:
        raise ValueError("binary files are not emitted through the text adapter")
    return raw.decode("utf-8", errors="replace")


def file_operation(name: str, reg: Registry, args: list[str]) -> dict[str, Any]:
    if name == "root.list":
        return {"roots": [{**item, "path": expand(item["path"])} for item in reg.roots],
                "count": len(reg.roots)}
    root_id = args[0]
    relative = (args[2] if len(args) == 3 else ".") if name == "file.search" else (args[1] if len(args) > 1 else ".")
    path, root_spec = _bounded_path(reg, root_id, relative)
    root = Path(expand(root_spec["path"])).resolve()
    if name == "file.list":
        if not path.is_dir():
            raise ValueError(f"not a directory: {relative}")
        rows = []
        for child in sorted(path.iterdir(), key=lambda item: item.name)[:500]:
            try:
                admitted, _ = _bounded_path(reg, root_id, str(child.relative_to(root)))
                if not (admitted.is_file() or admitted.is_dir()):
                    continue
                rows.append({"name": child.name, "type": "dir" if admitted.is_dir() else "file",
                             "bytes": admitted.stat().st_size if admitted.is_file() else None})
            except (OSError, ValueError, PermissionError):
                continue
        return {"root": root_id, "path": relative, "entries": rows, "count": len(rows),
                "truncated": len(rows) == 500}
    if name == "file.show":
        return {"root": root_id, "path": relative, "text": _text_file(path)}
    if name == "file.hash":
        if not path.is_file(): raise ValueError(f"not a file: {relative}")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""): digest.update(chunk)
        return {"root": root_id, "path": relative, "algorithm": "sha256", "digest": digest.hexdigest(),
                "bytes": path.stat().st_size}
    if name == "file.search":
        query = args[1]; base_relative = relative
        if not path.is_dir(): raise ValueError(f"not a directory: {base_relative}")
        matches = []; scanned = 0; visited = 0; truncated = False
        # Walk only admitted directories; never traverse a protected subtree.
        pending = [path]
        while pending and not truncated:
            directory = pending.pop()
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        if visited >= 4000 or len(matches) >= 200:
                            truncated = True
                            break
                        visited += 1
                        item = Path(entry.path)
                        try:
                            relative_item = str(item.relative_to(root))
                            admitted, _ = _bounded_path(reg, root_id, relative_item)
                            if admitted.is_dir():
                                pending.append(admitted)
                                continue
                            if not admitted.is_file() or admitted.stat().st_size > 262_144:
                                continue
                            text = _text_file(admitted)
                        except (OSError, ValueError, PermissionError):
                            continue
                        scanned += 1
                        for line_no, line in enumerate(text.splitlines(), 1):
                            if query.lower() in line.lower():
                                matches.append({"path": relative_item, "line": line_no, "text": line[:500]})
                                if len(matches) >= 200:
                                    truncated = True
                                    break
                        if truncated: break
            except OSError:
                continue
        return {"root": root_id, "path": base_relative, "query": query, "matches": matches,
                "count": len(matches), "files_scanned": scanned, "truncated": truncated}
    raise ValueError(f"unknown file operation: {name}")


def _repository(reg: Registry, repo_id: str) -> tuple[dict[str, Any], Path]:
    spec = _registry_item(reg.repositories, repo_id, "repository")
    root = Path(expand(spec["root"])).resolve()
    if not root.is_dir(): raise ValueError(f"repository root unavailable: {root}")
    return spec, root


def _package_manifests(root: Path) -> list[tuple[Path, dict[str, Any]]]:
    rows = []
    for path in root.rglob("package.json"):
        if any(part in {"node_modules", ".git", ".venv", "vendor"} for part in path.parts): continue
        try: data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError): continue
        rows.append((path, data))
    return sorted(rows, key=lambda item: str(item[0]))


def repo_task_argv(reg: Registry, args: list[str], safe_only: bool) -> list[str]:
    if len(args) != 3: raise ValueError("usage: repo task <check|run> REPO MANIFEST TASK")
    spec, root = _repository(reg, args[0])
    manifest = (root / args[1]).resolve()
    try: manifest.relative_to(root)
    except ValueError as exc: raise PermissionError("manifest escapes registered repository") from exc
    if manifest.name != "package.json" or any(p in {"node_modules", ".git", ".venv", "vendor"} for p in manifest.parts):
        raise PermissionError("task manifest is outside the registered package graph")
    try: data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc: raise ValueError("package manifest unavailable") from exc
    task = args[2]
    if task not in data.get("scripts", {}): raise ValueError(f"unknown registered task: {task}")
    safe = re.fullmatch(r"(?:test|lint|typecheck|type-check|format:check|build|build:check|claims:check|tier-claims:check|verify:[A-Za-z0-9_.:-]+|seo:canary|tier:audit)", task)
    if safe_only and not safe: raise PermissionError("task is outside the verification/build profile; use `repo task run` with approval")
    manager = spec.get("manager", "npm")
    package_dir = str(manifest.parent)
    return (["pnpm", "--dir", package_dir, "run", task] if manager == "pnpm" else
            ["npm", "--prefix", package_dir, "run", task])


def repository_operation(name: str, reg: Registry, args: list[str]) -> dict[str, Any]:
    if name == "repo.list":
        rows = [{**item, "root": expand(item["root"]), "present": Path(expand(item["root"])).is_dir()}
                for item in reg.repositories]
        return {"repositories": rows, "count": len(rows)}
    spec, root = _repository(reg, args[0])
    if name == "repo.task.list":
        manifests = []
        for path, data in _package_manifests(root):
            manifests.append({"manifest": str(path.relative_to(root)), "package": data.get("name"),
                              "tasks": sorted(data.get("scripts", {}))})
        return {"repository": spec["id"], "root": str(root), "manifests": manifests,
                "manifest_count": len(manifests), "task_count": sum(len(row["tasks"]) for row in manifests)}
    commands = {"repo.status": ["git", "-C", str(root), "status", "--short", "--branch"],
                "repo.diff": ["git", "-C", str(root), "diff", "--stat", "--", "."],
                "repo.log": ["git", "-C", str(root), "log", "-20", "--oneline", "--decorate"]}
    result = _run_result(commands[name], timeout=20)
    if not result["ok"]: raise RuntimeError(result["stderr"] or f"git exited {result['returncode']}")
    return {"repository": spec["id"], "root": str(root), "stdout": result["stdout"][:100_000]}


def endpoint_operation(name: str, reg: Registry, args: list[str]) -> dict[str, Any]:
    if name == "endpoint.list": return {"endpoints": reg.endpoints, "count": len(reg.endpoints)}
    item = _registry_item(reg.endpoints, args[0], "endpoint")
    started = time.monotonic()
    request = urllib.request.Request(item["url"], headers={"User-Agent": "arc-spine/1"})
    try:
        with urllib.request.urlopen(request, timeout=4) as response:
            body = response.read(2048)
            return {"id": item["id"], "url": item["url"], "reachable": True,
                    "status": response.status, "latency_ms": round((time.monotonic()-started)*1000),
                    "content_type": response.headers.get("Content-Type"), "sample_bytes": len(body)}
    except (urllib.error.URLError, TimeoutError) as exc:
        return {"id": item["id"], "url": item["url"], "reachable": False,
                "latency_ms": round((time.monotonic()-started)*1000), "error": error_text(exc)}


def available(cmd: Command) -> tuple[bool, str]:
    if cmd.maturity == "planned":
        return False, "planned"
    if cmd.provider == "builtin":
        return True, "builtin"
    argv = cmd.raw.get("argv", [])
    if not argv:
        return False, "no provider operation"
    exe = expand(argv[0])
    ok = Path(exe).exists() if "/" in exe else shutil.which(exe) is not None
    return ok, exe if ok else f"missing: {exe}"


def _read(path: str, default: str = "unknown") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def _read_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _run_head(argv: list[str], timeout: int = 4) -> str:
    try:
        p = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=provider_env())
        return (p.stdout or p.stderr).strip()[:4000]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable: {error_text(exc)}"


def _run_result(argv: list[str], timeout: int = 8, success_codes: tuple[int, ...] = (0,)) -> dict[str, Any]:
    try:
        p = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, env=provider_env())
        return {"ok": p.returncode in success_codes, "returncode": p.returncode,
                "stdout": p.stdout, "stderr": p.stderr}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": error_text(exc)}


# Local tool selectors the read-only probes need (docker, systemctl --user, git).
PROBE_ENV = (*DOCKER_ENV, "DBUS_SESSION_BUS_ADDRESS")


def provider_env(declared: tuple[str, ...] | list[str] = (),
                 inject: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for a registered provider or probe: base names, ARC's own
    configuration pointers and the names the registry entry declares. Never the
    caller's credentials or identity switches (see procenv)."""
    return child_env((*PROBE_ENV, *declared), arc_config=True, inject=inject)


def command_env(cmd: Command) -> dict[str, str]:
    """A registered command's environment, with the credentials it declares in
    ``secrets`` fetched now from the credential broker (or the account's key
    service where the host runs no broker) and passed only to this child."""
    from .broker import brokered_environment
    secrets_map = cmd.raw.get("secrets") or {}
    inject = brokered_environment(cmd.raw.get("workload", "arc"), secrets_map) if secrets_map else None
    return provider_env(cmd.raw.get("env", ()), inject)


def dependency_report(reg: Registry, versions: bool = True) -> list[dict[str, Any]]:
    rows = []
    for item in reg.dependencies:
        executable = item["executable"]
        location = shutil.which(executable)
        version = None
        if versions and location and item.get("probe"):
            version = _run_head(item["probe"], timeout=3).splitlines()[0]
        rows.append({**item, "available": bool(location), "location": location, "version": version})
    return rows


def validate_args(cmd: Command, args: list[str]) -> None:
    policy = cmd.raw.get("arg_policy")
    if not policy:
        return
    minimum = int(policy.get("min", 0)); maximum = int(policy.get("max", 10_000))
    if not minimum <= len(args) <= maximum:
        raise ValueError(f"{cmd.path} expects between {minimum} and {maximum} arguments")
    patterns = policy.get("patterns", [])
    for index, value in enumerate(args):
        if value.startswith("-") and not policy.get("allow_options", False):
            raise ValueError(f"argument {index + 1} is outside the registered input contract")
        pattern = patterns[index] if index < len(patterns) else policy.get("rest_pattern")
        if pattern and not re.fullmatch(pattern, value):
            raise ValueError(f"argument {index + 1} is outside the registered input contract")


def coverage_report(reg: Registry) -> dict[str, Any]:
    rows = []
    covered = 0
    for subsystem in reg.subsystems:
        domains = set(subsystem.get("domains", [subsystem["id"]]))
        commands = [cmd for cmd in reg.commands if cmd.domain in domains]
        # Coverage is a contract/readiness measure, not a report about the host running the
        # client. Provider availability is reported separately by system doctor; otherwise a
        # macOS review checkout would make a Linux-ready registry look structurally uncovered.
        operational = [cmd for cmd in commands if cmd.maturity == "operational"]
        planned = [cmd for cmd in commands if cmd.maturity == "planned"]
        experimental = [cmd for cmd in commands if cmd.maturity == "experimental"]
        state = "operational" if operational else ("mapped" if commands else "uncovered")
        if commands: covered += 1
        rows.append({**subsystem, "state": state, "commands": len(commands),
                     "operational": len(operational), "experimental": len(experimental),
                     "planned": len(planned)})
    return {"subsystems": rows, "documented": len(rows), "covered": covered,
            "uncovered": [row["id"] for row in rows if row["state"] == "uncovered"]}


def transfer_report(reg: Registry) -> dict[str, Any]:
    coverage = coverage_report(reg)
    counts = {state: sum(cmd.maturity == state for cmd in reg.commands)
              for state in ("operational", "experimental", "planned")}
    arc_path = shutil.which("arc"); jr_path = shutil.which("jr")
    nonoperational_subsystems = [row["id"] for row in coverage["subsystems"] if row["state"] != "operational"]
    return {
        "public_entrypoints": {"arc": arc_path, "jr": jr_path},
        "registry_valid": not reg.errors(), "subsystems_uncovered": coverage["uncovered"],
        "subsystems_not_operational": nonoperational_subsystems,
        "commands": {"total": len(reg.commands), **counts},
        "read_only_front_ready": not reg.errors() and not nonoperational_subsystems,
        "exclusive_write_front_ready": (not reg.errors() and not nonoperational_subsystems and
                                          counts["planned"] == 0 and counts["experimental"] == 0),
        "next_gate": "install side-by-side read-only entrypoints" if not arc_path else
                     "migrate direct write paths by namespace and verify receipts",
        "rule": "legacy write paths remain authoritative until their namespace passes parity and rollback gates",
    }


def system_inventory() -> dict[str, Any]:
    probes = {
        "kernel": ["uname", "-a"], "cpu": ["lscpu"], "memory": ["free", "-h"],
        "block_devices": ["lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS"],
        "filesystems": ["df", "-hT"],
        "virtualization": ["systemd-detect-virt"],
    }
    return {name: _run_head(argv, timeout=5) for name, argv in probes.items()}


def corpus_status() -> dict[str, Any]:
    source = Path(expand("{junior}")) / "corpus"
    runtime = Path("/srv/home-cloud/junior/corpus/corpus.db")
    files = [path for path in source.rglob("*") if path.is_file()] if source.exists() else []
    allowlist = source / "allowlist.txt"
    coverage = source / "coverage-registry.jsonl"
    return {
        "source_root": str(source), "source_files": len(files),
        "allowlist_entries": len([line for line in _read(str(allowlist), "").splitlines()
                                  if line.strip() and not line.lstrip().startswith("#")]),
        "coverage_records": len([line for line in _read(str(coverage), "").splitlines() if line.strip()]),
        "database": str(runtime), "database_present": runtime.exists(),
        "database_bytes": runtime.stat().st_size if runtime.exists() else 0,
        "quarantine": "/srv/home-cloud/junior/quarantine",
    }


def runtime_group_status(group: str) -> dict[str, Any]:
    probes = {
        "observability": {"swarm": ["docker", "stack", "services", "observability"]},
        "database": {
            "swarm": ["docker", "service", "ls"],
            "host_containers": ["docker", "ps", "-a", "--filter", "name=mariadb"],
        },
        "edge": {
            "traefik": ["docker", "stack", "services", "traefik"],
            "registry": ["docker", "stack", "services", "registry"],
        },
        "messaging": {
            "mosquitto": ["systemctl", "status", "mosquitto", "--no-pager"],
            "postfix": ["systemctl", "status", "postfix", "--no-pager"],
        },
        "browser": {"swarm": ["docker", "stack", "services", "browsers"]},
        "mobile": {"containers": ["docker", "ps", "-a", "--filter", "name=android"]},
        "library": {
            "kiwix": ["docker", "ps", "-a", "--filter", "name=kiwix"],
            "romm": ["docker", "ps", "-a", "--filter", "name=romm"],
        },
    }
    if group not in probes:
        raise ValueError(f"unknown runtime group: {group}")
    results = {name: _run_result(argv, success_codes=(0, 3)) for name, argv in probes[group].items()}
    if not any(item["ok"] for item in results.values()):
        reasons = "; ".join(f"{name}: {item['stderr'].strip() or 'exit ' + str(item['returncode'])}"
                            for name, item in results.items())
        raise RuntimeError(f"{group} status providers unavailable: {reasons}")
    return results


def scheduler_cron() -> dict[str, Any]:
    roots = [Path("/etc/crontab"), Path("/etc/cron.d"), Path("/etc/cron.daily"),
             Path("/etc/cron.hourly"), Path("/etc/cron.weekly"), Path("/etc/cron.monthly")]
    rows = []
    for root in roots:
        if root.is_file():
            rows.append({"path": str(root), "type": "crontab", "present": True})
        elif root.is_dir():
            for child in sorted(root.iterdir()):
                if child.is_file() and not child.name.startswith("."):
                    rows.append({"path": str(child), "type": root.name, "executable": os.access(child, os.X_OK)})
    user = _run_result(["crontab", "-l"], timeout=5, success_codes=(0, 1))
    user_lines = [line for line in user["stdout"].splitlines() if line.strip() and not line.lstrip().startswith("#")]
    return {"system_entries": rows, "system_count": len(rows), "user": os.environ.get("USER", "unknown"),
            "user_entries": user_lines, "user_count": len(user_lines)}


def _line_count(argv: list[str], success_codes: tuple[int, ...] = (0,)) -> dict[str, Any]:
    result = _run_result(argv, timeout=12, success_codes=success_codes)
    return {"count": len([line for line in result["stdout"].splitlines() if line.strip()]),
            "reachable": result["ok"], "error": result["stderr"].strip()[:500] if not result["ok"] else None}


def _managed_executable_audit(reg: Registry) -> dict[str, Any]:
    provider_tokens: dict[str, list[str]] = {}
    for cmd in reg.commands:
        for token in cmd.raw.get("argv", []):
            expanded = expand(token)
            if "/" in expanded:
                try: provider_tokens.setdefault(str(Path(expanded).resolve()), []).append(cmd.id)
                except OSError: pass
    assets = []; unclassified = []
    for root_spec in reg.managed_executables:
        root = Path(expand(root_spec["root"])).resolve()
        excludes = set(root_spec.get("exclude", []))
        if not root.is_dir():
            unclassified.append({"root": root_spec["id"], "path": str(root), "reason": "managed root unavailable"})
            continue
        for path in sorted(root.rglob("*")):
            try: is_executable = path.is_file() and bool(path.stat().st_mode & 0o111)
            except OSError: continue
            if not is_executable or any(part in excludes for part in path.relative_to(root).parts): continue
            relative = str(path.relative_to(root)); key = f"{root_spec['id']}:{relative}"
            override = reg.executable_classifications.get(key)
            routes = provider_tokens.get(str(path.resolve()), [])
            if override:
                classification = override["class"]; routes = sorted(set(routes + [override["route"]]))
            elif routes:
                classification = "managed-provider"
            else:
                classification = "unclassified"
                unclassified.append({"root": root_spec["id"], "path": relative,
                                     "reason": "no exact registered provider route or explicit classification"})
            assets.append({"root": root_spec["id"], "path": relative,
                           "classification": classification, "routes": sorted(set(routes))})
    return {"assets": assets, "count": len(assets), "unclassified": unclassified,
            "unclassified_count": len(unclassified)}


def surface_audit(reg: Registry) -> dict[str, Any]:
    classes = []
    unmapped_classes = []
    inspect_unready = []
    for surface in reg.surface_classes:
        routes = [reg.by_id.get(route) for route in surface.get("routes", [])]
        missing = [route for route, command in zip(surface.get("routes", []), routes) if command is None]
        inspect = [cmd for cmd in routes if cmd and cmd.effect == "observe" and cmd.maturity != "planned"]
        ready = [cmd.id for cmd in inspect if available(cmd)[0]]
        controls = [cmd.id for cmd in routes if cmd and cmd.effect != "observe"]
        row = {**surface, "missing_routes": missing, "inspect_routes_ready": ready,
               "control_routes": controls, "mapped": not missing, "inspect_ready": bool(ready)}
        classes.append(row)
        if missing: unmapped_classes.append(surface["id"])
        if not ready: inspect_unready.append(surface["id"])
    executables = _managed_executable_audit(reg)
    inventories = {
        "systemd": {kind: _line_count(["systemctl", "list-unit-files", f"--type={kind}", "--no-legend", "--no-pager"])
                    for kind in ("service", "timer", "socket", "path", "mount", "automount", "target")},
        "docker": {
            "stacks": _line_count(["docker", "stack", "ls", "--format", "{{.Name}}"]),
            "services": _line_count(["docker", "service", "ls", "--format", "{{.Name}}"]),
            "containers": _line_count(["docker", "ps", "-a", "--format", "{{.ID}}"]),
            "images": _line_count(["docker", "image", "ls", "-q"]),
            "volumes": _line_count(["docker", "volume", "ls", "-q"]),
            "networks": _line_count(["docker", "network", "ls", "-q"]),
        },
        "repositories": {"count": len(reg.repositories),
                         "package_manifests": sum(len(_package_manifests(Path(expand(item["root"]))))
                                                  for item in reg.repositories if Path(expand(item["root"])).is_dir())},
        "endpoints": {"count": len(reg.endpoints)},
        "dependencies": {"count": len(reg.dependencies),
                         "available": sum(item["available"] for item in dependency_report(reg, versions=False))},
        "managed_executables": {"count": executables["count"]},
    }
    passed = not unmapped_classes and not inspect_unready and not executables["unclassified"] and not reg.errors()
    return {"schema": "arc.surface-audit/v1", "passed": passed,
            "criterion": "every declared class has registered routes and a live inspect route; every managed executable is routed or explicitly classified",
            "surface_classes": classes, "class_count": len(classes),
            "unmapped_classes": unmapped_classes, "inspect_unready_classes": inspect_unready,
            "managed_executables": executables, "inventories": inventories,
            "registry_errors": reg.errors(),
            "limits": ["coverage is bounded to the declared census roots and installed providers",
                       "arbitrary shell, raw SQL, secret retrieval, and unregistered remote execution remain intentionally excluded"]}


def _resolve_command(reg: "Registry", key: str):
    """Find a command by id, full path, or space-joined words."""
    if key in reg.by_id:
        return reg.by_id[key]
    return next((c for c in reg.commands
                 if c.path == key or " ".join(c.words) == key), None)


def _actor_eligibility(cmd, actor: dict[str, Any], reg: "Registry" = None) -> dict[str, Any]:
    """Mirror the REAL gate (governance + authorize) so `explain` tells the truth about what this
    actor can run right now — the GENESIS promise: know what you can do, and why. The namespaces
    matter: `role` is a POSITION (command/pilot/copilot/worker/human) with a max_effect; the held
    `seats` are FUNCTION seats (executor/planner/ticketer/…). `cmd.raw['seats']` lists allowed
    POSITIONS; `cmd.raw['role']` names a required FUNCTION seat."""
    from .policy import EFFECT_ORDER
    role = (actor or {}).get("role", "")
    seats = set((actor or {}).get("seats") or ([actor.get("seat")] if actor and actor.get("seat") else []))
    need_positions = cmd.raw.get("seats")     # allowed positions
    need_function_seat = cmd.raw.get("role")  # required function seat
    governed = EFFECT_ORDER.get(cmd.effect, 0) > EFFECT_ORDER["observe"]
    eligible = True
    blocks, notes = [], []
    if role == "command":
        notes.append("command authority (SSH owner / root) — sovereign, overrides role/seat gates")
    else:
        # Founder's rule: no seat, no access to any governed (effect > observe) action.
        if governed and not seats:
            eligible = False
            blocks.append("no active seat — governed actions require a held seat (no seat, no access)")
        pos = (reg.roles.get(role) if reg else None) or {}
        max_eff = pos.get("max_effect", "observe")
        if EFFECT_ORDER.get(cmd.effect, 0) > EFFECT_ORDER.get(max_eff, 0):
            eligible = False
            blocks.append(f"position '{role or 'none'}' is limited to {max_eff}; command is {cmd.effect}")
        if need_positions and role not in need_positions:
            eligible = False
            blocks.append(f"needs one of positions {need_positions}; you are '{role or 'none'}'")
        if need_function_seat:
            permitted = pos.get("roles", [])
            if permitted and need_function_seat not in permitted:
                eligible = False
                blocks.append(f"position '{role}' cannot hold the {need_function_seat} seat")
            elif reg and reg.seats.get(need_function_seat, {}).get("singleton") and need_function_seat not in seats:
                eligible = False
                blocks.append(f"needs the active {need_function_seat} seat; you hold {sorted(seats) or 'none'}")
    eff = cmd.effect
    if eff in ("consequential", "destructive"):
        notes.append(f"{eff}: even when eligible, pauses for approval ({cmd.raw.get('approval', 'confirmation')})")
    elif eff == "mutate":
        notes.append("mutate: acquires a lock and writes a receipt")
    elif eff == "record":
        notes.append("record: appends a governed evidence record")
    return {"eligible": eligible, "blocks": blocks, "notes": notes}


def command_introspection(name: str, reg: "Registry", args: list[str], actor: dict[str, Any]) -> dict[str, Any]:
    """explain/why + examples — the CLI made self-describing and governance-legible."""
    if not args:
        raise ValueError(f"usage: {name.replace('.', ' ')} <id|path>")
    key = " ".join(args)
    cmd = _resolve_command(reg, key) or _resolve_command(reg, args[0])
    if not cmd:
        near = [c.path for c in reg.commands if args[0] in c.id or args[0] in c.path][:8]
        return {"ok": False, "error": f"unknown command '{key}'", "did_you_mean": near}
    raw = cmd.raw
    slots = sorted({int(m) for x in raw.get("argv", []) if isinstance(x, str)
                    for m in re.findall(r"\{(\d+)\}", x)})
    if name == "command.examples":
        ph = [f"<arg{i}>" for i in range(len(slots))]
        base = f"{cmd.path}" + "".join(f" {p}" for p in ph)
        examples = [f"arc-spine {base}"]
        if "jr" in cmd.surfaces or "both" in cmd.surfaces:
            examples.append(f"jr-spine {base}")
        if cmd.effect != "observe":
            examples.append(f"arc-spine --dry-run {base}          # preview, no mutation")
        examples.append(f"arc-spine --json {cmd.path.split()[0]} ...   # machine-readable output")
        return {"ok": True, "command": cmd.path, "effect": cmd.effect,
                "args_expected": len(slots), "examples": examples,
                "note": "positional args fill the provider's {N} slots in order"}
    # command.explain / why
    return {"ok": True, "command": cmd.path, "id": cmd.id, "summary": raw.get("summary"),
            "contract": {"effect": cmd.effect, "s_level": raw.get("s_level"), "role": raw.get("role"),
                         "seats": raw.get("seats"), "approval": raw.get("approval"),
                         "evidence": raw.get("evidence"), "rollback": raw.get("rollback"),
                         "provider": cmd.provider, "maturity": raw.get("maturity"),
                         "surfaces": cmd.surfaces, "args_expected": len(slots)},
            "actor": {"id": (actor or {}).get("id"), "role": (actor or {}).get("role"),
                      "seat": (actor or {}).get("seat"), "seats": (actor or {}).get("seats")},
            "eligibility": _actor_eligibility(cmd, actor, reg)}


def completion_script(reg: "Registry", args: list[str]) -> dict[str, Any]:
    """Emit a shell completion script DERIVED FROM THE REGISTRY — so every command
    (now or future) tab-completes with zero maintenance. Sourceable: prints raw."""
    shell = (args[0] if args else "bash").lower()
    tree: dict[str, set] = {}
    for c in reg.commands:
        w = c.words
        if not w:
            continue
        tree.setdefault(w[0], set())
        if len(w) >= 2:
            tree[w[0]].add(w[1])
    nouns = sorted(tree)
    if shell == "zsh":
        lines = ["#compdef arc-spine jr-spine",
                 "# generated from the arc command registry",
                 "_arc_spine() {",
                 "  local -a nouns; local state",
                 "  _arguments '1: :->noun' '2: :->verb' '*: :->args'",
                 "  case $state in",
                 f"    noun) compadd {' '.join(nouns)} ;;",
                 "    verb) case $words[2] in"]
        for n in nouns:
            lines.append(f"      {n}) compadd {' '.join(sorted(tree[n]))} ;;")
        lines += ["    esac ;;", "  esac", "}", "_arc_spine \"$@\""]
    else:  # bash
        lines = ["# arc-spine / jr-spine bash completion — generated from the registry",
                 "_arc_spine_complete() {",
                 '  local cur prev; cur="${COMP_WORDS[COMP_CWORD]}"; prev="${COMP_WORDS[COMP_CWORD-1]}"',
                 f'  local nouns="{" ".join(nouns)}"',
                 '  if [ "$COMP_CWORD" -le 1 ]; then COMPREPLY=( $(compgen -W "$nouns" -- "$cur") ); return; fi',
                 '  if [ "$COMP_CWORD" -eq 2 ]; then case "${COMP_WORDS[1]}" in']
        for n in nouns:
            lines.append(f'    {n}) COMPREPLY=( $(compgen -W "{" ".join(sorted(tree[n]))}" -- "$cur") );;')
        lines += ['  esac; fi',
                  '  if [[ "$cur" == -* ]]; then COMPREPLY=( $(compgen -W "--json --dry-run --yes --watch --output --query --quiet --help --version" -- "$cur") ); fi',
                  "}",
                  "complete -F _arc_spine_complete arc-spine",
                  "complete -F _arc_spine_complete jr-spine"]
    script = "\n".join(lines) + "\n"
    return {"stdout": script, "stderr": "",
            "_install": f'eval "$(arc-spine completion {shell})"  # add to your shell rc'}


def history_view(store: "StateStore | None", args: list[str]) -> dict[str, Any]:
    """Time-travel: every command that ran, from the (already secret-scrubbed) ledger.
    `history [N]` shows the last N; `history --since=<iso>` is the Δ window."""
    limit, since = 20, None
    for a in args:
        s = str(a)
        if s.isdigit():
            limit = int(s)
        elif s.startswith("--since="):
            since = s.split("=", 1)[1]
        elif s not in ("since",):
            since = s
    rows = store.requests(limit=500) if store else []
    if since:
        rows = [r for r in rows if str(r.get("created_at", "")) >= since]
    rows = rows[:limit]
    view = [{"id": r.get("id"), "command": r.get("command_id"), "state": r.get("state"),
             "at": r.get("created_at"), "args": r.get("args")} for r in rows]
    return {"history": view, "count": len(view), "since": since}


def request_replay(store: "StateStore | None", args: list[str], reg: "Registry") -> dict[str, Any]:
    """Time-travel: reconstruct a past request by id prefix and show the exact command to repeat it."""
    if not args:
        raise ValueError("usage: request replay <REQ-id>")
    rid = str(args[0])
    rows = store.requests(limit=1000) if store else []
    m = next((r for r in rows if str(r.get("id", "")).startswith(rid)), None)
    if not m:
        return {"ok": False, "error": f"no request matching '{rid}'"}
    cmd = reg.by_id.get(m.get("command_id"))
    try:
        parsed = json.loads(m.get("args") or "[]")
    except (ValueError, TypeError):
        parsed = m.get("args")
    rerun = f"arc-spine {cmd.path} " + " ".join(str(x) for x in (parsed or [])) if cmd else str(m.get("command_id"))
    return {"ok": True, "request": m, "rerun": rerun.strip(),
            "note": "ledger is already secret-scrubbed; 'rerun' repeats the same governed command"}


def builtin(name: str, reg: Registry, args: list[str], store: StateStore | None = None,
            actor: dict[str, Any] | None = None, model: str | None = None) -> dict[str, Any]:
    if (name.startswith("library.") or name.startswith("entity.") or
            name.startswith("assertion.") or name.startswith("capability.") or
            name.startswith("decision.") or
            (name.startswith("security.") and name != "security.confrontations") or
            name.startswith("storage.") or name.startswith("acquisition.") or name.startswith("learning.") or
            name.startswith("work.generate.") or name.startswith("relation.") or name == "pack.activate"):
        # Library mutations still pass the outer ARC request/policy/seat/approval/lock gate;
        # the v3 store adds its own expected-revision, idempotency, fencing and signed receipt.
        return library_builtin(name, args, (actor or {}).get("id", "unknown"), reg.fingerprint)
    if name == "identity":
        return actor or identity(store=store)
    if name == "identity.session.issue":
        if not store or len(args) not in {2, 3}:
            raise ValueError("usage: identity session issue <actor-id> <role> [ttl-hours]")
        if args[1] not in reg.roles:
            raise ValueError(f"unknown role: {args[1]}")
        from .policy import JUNIOR_NATIVE_POSITIONS, is_junior
        if args[1] in JUNIOR_NATIVE_POSITIONS and not is_junior(args[0]):
            raise ValueError(f"'{args[1]}' is a Junior-native position — cannot issue it to '{args[0]}'; "
                             "Captain and Copilot belong to Junior alone")
        # MICRO-AGENT RULE: Junior is the sole macro orchestrator. A non-command issuer (Junior/copilot)
        # may spawn ONLY bounded micro-agents — the 'worker' seat (bounded, isolated, execute+ticket+audit,
        # never drives). It may never mint a pilot, copilot, or command peer. The cap is on what Junior
        # SPAWNS; Junior itself operates fully in whatever seat it holds.
        issuer = (actor or {}).get("role", "")
        if issuer != "command" and args[1] != "worker":
            raise ValueError(
                f"micro-agent cap: {issuer or 'this seat'} may spawn only bounded 'worker' micro-agents, "
                f"not '{args[1]}' — only Command mints a full seat"
            )
        ttl = int(args[2]) if len(args) == 3 else 8
        if not 1 <= ttl <= 24:
            raise ValueError("session TTL must be between 1 and 24 hours")
        return store.issue_session(args[0], args[1], ttl)
    if name == "identity.session.revoke":
        if not store or len(args) != 1:
            raise ValueError("usage: identity session revoke SES-ID")
        return store.revoke_session(args[0])
    if name in {"actor.list", "actor.register", "actor.revoke"}:
        from .policy import load_roster, _roster_path
        roster = load_roster()
        if name == "actor.list":
            return {"sovereign": roster.get("sovereign", []), "actors": roster.get("actors", []),
                    "count": len(roster.get("actors", [])),
                    "note": "sovereign = SSH owner + root (never gated); listed actors are seat-eligible after Junior sign-off"}
        # register/revoke MUTATE the Junior-governed roster — dispatch already gated role∈{command,copilot}
        path = Path(_roster_path())
        actors = roster.setdefault("actors", [])
        if name == "actor.register":
            if len(args) < 2:
                raise ValueError("usage: actor register <id> <role> [allowed-seat ...]")
            aid, arole = args[0], args[1]
            if arole not in reg.roles:
                raise ValueError(f"unknown role '{arole}' (one of {sorted(reg.roles)})")
            from .policy import JUNIOR_NATIVE_POSITIONS, is_junior
            if arole in JUNIOR_NATIVE_POSITIONS and not is_junior(aid):
                raise ValueError(f"'{arole}' is a Junior-native position — cannot register '{aid}' to it; "
                                 "Captain and Copilot belong to Junior alone")
            entry = {"id": aid, "kind": "ai" if aid.startswith("ai:") else "human", "role": arole,
                     "seats_allowed": args[2:], "registered_by": (actor or {}).get("id", "unknown"),
                     "registered_at": dt.datetime.now(dt.timezone.utc).date().isoformat(), "status": "active"}
            existing = next((a for a in actors if a.get("id") == aid), None)
            if existing: existing.update(entry)
            else: actors.append(entry)
            path.write_text(json.dumps(roster, indent=2) + "\n", encoding="utf-8")
            return {"registered": aid, "role": arole, "seats_allowed": args[2:],
                    "by": entry["registered_by"], "roster_size": len(actors)}
        if len(args) != 1:
            raise ValueError("usage: actor revoke <id>")
        hit = next((a for a in actors if a.get("id") == args[0]), None)
        if not hit:
            raise ValueError(f"not on roster: {args[0]}")
        hit["status"] = "revoked"; hit["revoked_by"] = (actor or {}).get("id")
        path.write_text(json.dumps(roster, indent=2) + "\n", encoding="utf-8")
        return {"revoked": args[0], "by": hit.get("revoked_by")}
    if name in {"authority.grant", "authority.revoke", "authority.list"}:
        from .policy import _delegations_path, load_delegations
        path = Path(_delegations_path())
        if name == "authority.list":
            now = int(time.time())
            rows = [{**d, "expired": int(d.get("expires_at", 0)) <= now,
                     "hours_left": round(max(0, int(d.get("expires_at", 0)) - now) / 3600, 1)}
                    for d in load_delegations()]
            return {"delegations": rows, "active": sum(1 for d in rows if d["status"] == "active" and not d["expired"])}
        try:
            doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"delegations": []}
        except ValueError:
            doc = {"delegations": []}
        dels = doc.setdefault("delegations", [])
        if name == "authority.grant":
            if len(args) < 2:
                raise ValueError("usage: authority grant <grantee: actor-id|position|seat> <hours> "
                                 "[--scope production-push|*] [--ceiling consequential|destructive] [--note S]")
            grantee, hours = args[0], float(args[1])
            scope = args[args.index("--scope") + 1] if "--scope" in args else "production-push"
            ceiling = args[args.index("--ceiling") + 1] if "--ceiling" in args else "consequential"
            note = " ".join(args[args.index("--note") + 1:]) if "--note" in args else ""
            now = int(time.time())
            gid = "DLG-" + uuid.uuid4().hex[:10]
            entry = {"id": gid, "grantee": grantee, "scope": scope, "effect_ceiling": ceiling,
                     "granted_by": (actor or {}).get("id", "unknown"), "granted_at": now,
                     "expires_at": now + int(hours * 3600), "hours": hours, "note": note, "status": "active"}
            dels.append(entry)
            path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            return {"granted": gid, "grantee": grantee, "scope": scope, "ceiling": ceiling,
                    "hours": hours, "expires_at": entry["expires_at"], "by": entry["granted_by"]}
        # authority.revoke <id-or-grantee>
        if len(args) != 1:
            raise ValueError("usage: authority revoke <delegation-id|grantee>")
        hit = [d for d in dels if d.get("id") == args[0] or d.get("grantee") == args[0]]
        if not hit:
            raise ValueError(f"no delegation matching: {args[0]}")
        for d in hit:
            d["status"] = "revoked"; d["revoked_by"] = (actor or {}).get("id")
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        return {"revoked": [d["id"] for d in hit], "by": (actor or {}).get("id")}
    if name == "security.confrontations":
        limit = int(args[0]) if args and args[0].isdigit() else 20
        log = os.environ.get("ARC_CONFRONT_LOG", "/srv/home-cloud/arc/confrontations.jsonl")
        rows = []
        try:
            for line in Path(log).read_text(encoding="utf-8").splitlines()[-limit:]:
                try: rows.append(json.loads(line))
                except ValueError: pass
        except OSError: pass
        return {"confrontations": rows, "count": len(rows),
                "note": "ungoverned or off-seat action attempts — Junior + the pilot should address each"}
    if name == "factory.overview":
        return factory_overview(store)
    if name == "factory.trace":
        return factory_trace(store, " ".join(args))
    if name == "factory.why":
        return factory_why(store, " ".join(args))
    if name == "factory.evidence":
        return factory_evidence(store, " ".join(args))
    if name == "factory.search":
        return cited_search(" ".join(args))
    if name == "factory.impact":
        return factory_impact(store, " ".join(args))
    if name == "factory.palette":
        return factory_palette(reg, " ".join(args))
    if name == "factory.share":
        return factory_share(store, reg, args)
    if name == "policy.test":
        return factory_policy_test(reg, args, actor or identity(store=store), model)
    if name in {"factory.tour", "factory.next"}:
        return factory_onboarding(store, reg, actor or identity(store=store), name.split(".", 1)[1])
    if name == "ownership.show":
        return factory_ownership(store, " ".join(args))
    if name == "digest.generate":
        return factory_digest(store, args[0] if args else "daily")
    if name == "factory.context.packet":
        return factory_context_packet(store, reg, actor or identity(store=store), args)
    if name == "factory.orchestration.status":
        return factory_orchestration_status(reg)
    if name == "factory.audit.full":
        return factory_audit_full(store, reg, actor or identity(store=store))
    if name == "factory.plan.compile":
        return factory_compile_plan(store, reg, actor or identity(store=store), args)
    if name == "factory.plan.view":
        return factory_plan_view(store, args)
    if name == "factory.work.offer":
        return factory_work_offer(store, actor or identity(store=store), args)
    if name == "factory.work.take":
        return factory_work_take(store, actor or identity(store=store), args)
    if name == "factory.self.audit":
        return factory_self_audit(store, reg, args)
    if name == "factory.briefing": return factory_briefing(store, reg, actor or identity(store=store))
    if name == "factory.command.score": return factory_command_score(reg, args)
    if name == "factory.guide": return factory_guide(reg, args)
    if name == "factory.simulate": return factory_simulate(store, args)
    if name == "factory.replay": return factory_replay(store, args)
    if name == "factory.schedule": return factory_schedule_recommendation(store)
    if name == "factory.data.status": return factory_data_plane_status(store, args)
    if name == "factory.eval": return factory_evaluation(store, reg, args)
    if name == "factory.ledger.reconcile": return factory_reconcile_ledger(store, actor or identity(store=store), args)
    if name.startswith("factory.policy."): return factory_policy_control(store, actor or identity(store=store), name.rsplit(".",1)[1], args)
    if name.startswith("factory.agent."): return factory_agent_control(store, actor or identity(store=store), name.rsplit(".",1)[1], args)
    if name == "factory.halt": return factory_halt_control(store, actor or identity(store=store), args)
    if name.startswith("factory.broker."): return factory_broker(store, actor or identity(store=store), name.rsplit(".",1)[1].replace("-","-"), args)
    if name == "change.preview":
        return change_preview(reg, args, actor or identity(store=store))
    if name.startswith("incident."):
        return factory_incident(store, name.split(".", 1)[1], args, actor or identity(store=store))
    if name == "registry.validate":
        errors = reg.errors()
        return {"valid": not errors, "commands": len(reg.commands), "errors": errors}
    if name == "surface.list":
        return {"surface_classes": reg.surface_classes, "count": len(reg.surface_classes)}
    if name == "surface.show":
        item = _registry_item(reg.surface_classes, args[0], "surface")
        return {**item, "commands": [reg.by_id[route].raw for route in item.get("routes", [])
                                      if route in reg.by_id]}
    if name == "surface.audit":
        return surface_audit(reg)
    if name == "coverage.status":
        return coverage_report(reg)
    if name == "transfer.status":
        return transfer_report(reg)
    if name in {"command.explain", "command.examples"}:
        return command_introspection(name, reg, args, actor or identity(store=store))
    if name == "completion.generate":
        return completion_script(reg, args)
    if name == "history.show":
        return history_view(store, args)
    if name == "request.replay":
        return request_replay(store, args, reg)
    if name == "system.inventory":
        return system_inventory()
    if name == "corpus.status":
        return corpus_status()
    if name in {"root.list", "file.list", "file.show", "file.search", "file.hash"}:
        return file_operation(name, reg, args)
    if name in {"repo.list", "repo.status", "repo.diff", "repo.log", "repo.task.list"}:
        return repository_operation(name, reg, args)
    if name in {"endpoint.list", "endpoint.probe"}:
        return endpoint_operation(name, reg, args)
    if name == "scheduler.cron":
        return scheduler_cron()
    if name == "lxc.status":
        wrapper = shutil.which("lxc") or ("/usr/sbin/lxc" if Path("/usr/sbin/lxc").exists() else None)
        client = "/snap/bin/lxc" if Path("/snap/bin/lxc").exists() else None
        return {"bootstrap_wrapper": wrapper, "runtime_client": client,
                "runtime_installed": bool(client),
                "classification": "bootstrap-only" if wrapper and not client else
                                  ("runtime" if client else "unavailable"),
                "note": "status inspection never invokes the bootstrap wrapper"}
    if name.endswith(".status") and name.split(".", 1)[0] in {
            "observability", "database", "edge", "messaging", "browser", "mobile", "library"}:
        return runtime_group_status(name.split(".", 1)[0])
    if name == "registry.list":
        query = " ".join(args).lower()
        rows = []
        for c in reg.commands:
            if query and query not in (c.path + " " + c.summary + " " + c.domain).lower():
                continue
            ok, why = available(c)
            rows.append({"id": c.id, "path": c.path, "summary": c.summary, "domain": c.domain,
                         "effect": c.effect, "s_level": c.s_level, "maturity": c.maturity,
                         "available": ok, "availability": why, "surfaces": c.surfaces})
        return {"commands": rows, "count": len(rows)}
    if name == "registry.show":
        key = " ".join(args)
        c = reg.by_id.get(key) or next((x for x in reg.commands if x.path == key), None)
        if not c:
            raise ValueError(f"unknown command: {key}")
        ok, why = available(c)
        return {**c.raw, "available": ok, "availability": why}
    if name == "request.list":
        if not store: raise RuntimeError("state store unavailable")
        rows = store.requests()
        return {"requests": rows, "count": len(rows)}
    if name == "approval.list":
        if not store: raise RuntimeError("state store unavailable")
        status = args[0] if args else None
        rows = store.approvals(status)
        return {"approvals": rows, "count": len(rows)}
    if name == "approval.show":
        if not store or not args: raise ValueError("usage: approval show APR-ID")
        row = store.approval(args[0])
        if not row: raise ValueError(f"unknown approval: {args[0]}")
        return row
    if name == "approval.request":
        if not store or not args: raise ValueError("usage: approval request <command-id|command path> [args...]")
        target = reg.by_id.get(args[0])
        target_args = args[1:]
        if not target:
            target, target_args = reg.match(args, "arc")
        if not target or target.id.startswith("approval."):
            raise ValueError("approval target must be a registered non-approval command")
        actor = actor or identity(); model = model or model_identity()
        target_hash = request_hash(target.id, target_args, actor, model, reg.fingerprint)
        target_req = "REQ-" + uuid.uuid4().hex[:12]
        store.begin_request(target_req, target_hash, target.id, target_args, actor, model)
        approval_id = store.request_approval(target_req, target_hash, actor["id"])
        placeholder = {"request_id": target_req, "command_id": target.id, "state": "approval-required",
                       "approval_id": approval_id, "request_hash": target_hash}
        store.finish_request(target_req, "approval-required", placeholder)
        return {**placeholder, "command": target.path, "args": target_args,
                "execute": f"arc --approval {approval_id} {target.path}" +
                           (" " + " ".join(target_args) if target_args else "")}
    if name in {"approval.approve", "approval.reject"}:
        if not store or not args: raise ValueError(f"usage: {name.replace('.', ' ')} APR-ID [reason]")
        actor = actor or identity()
        decision = "approved" if name.endswith("approve") else "rejected"
        reason = " ".join(args[1:]) or decision
        return store.decide(args[0], decision, actor, reason)
    if name == "intent.plan":
        if not args: raise ValueError("usage: intent plan <natural-language intent>")
        return rank_intent(reg, " ".join(args), model or model_identity())
    if name == "toolchain.status":
        dependencies = dependency_report(reg)
        return {"dependencies": dependencies, "frameworks": reg.frameworks,
                "available": sum(1 for item in dependencies if item["available"]),
                "total": len(dependencies)}
    if name == "context":
        arc_bin = expand("{arc_bin}")
        cached_sitrep = _read_json("/srv/home-cloud/arc/sitrep.json")
        return {
            "host": socket.gethostname(), "identity": actor or identity(store=store),
            "model": {"id": model or model_identity(), "profile": reg.model_profile(model or model_identity())},
            "mode": _read("/srv/home-cloud/junior/state/mode"),
            "initiatives": _read("/srv/home-cloud/junior/state/initiatives", "").splitlines(),
            "seats": _run_head([f"{arc_bin}/arc-seat", "status"]),
            "situation": cached_sitrep if cached_sitrep is not None else "cached sitrep unavailable; run `arc system status`",
            "command_count": len(reg.commands),
            "surface_count": len(reg.surface_classes),
            "coverage": coverage_report(reg),
            "policy": {"seats": reg.roles, "roles": reg.seats},
            "map": "docs/SERVER-COVERAGE.md", "contract": "docs/CLI-ARCHITECTURE.md",
        }
    if name == "doctor":
        errors = reg.errors(); operational = [c for c in reg.commands if c.maturity == "operational"]
        missing = [{"id": c.id, "reason": available(c)[1]} for c in operational if not available(c)[0]]
        experimental = [c for c in reg.commands if c.maturity == "experimental"]
        experimental_missing = [{"id": c.id, "reason": available(c)[1]}
                                for c in experimental if not available(c)[0]]
        dependencies = dependency_report(reg, versions=False)
        coverage = coverage_report(reg)
        required_missing = [item["id"] for item in dependencies if item["required"] and not item["available"]]
        surface = surface_audit(reg) if reg.surface_classes else {"passed": True, "unmapped_classes": []}
        inspect_unready = surface.get("inspect_unready_classes", [])
        unclassified_exec = surface.get("managed_executables", {}).get("unclassified", [])
        healthy = not errors and not missing and not required_missing and surface["passed"]
        # Every failure condition must be legible: if the verdict is false, say exactly why.
        reasons = []
        if errors: reasons.append(f"{len(errors)} registry error(s)")
        if missing: reasons.append(f"{len(missing)} operational command(s) missing a provider")
        if required_missing: reasons.append(f"required dependencies missing: {required_missing}")
        if surface.get("unmapped_classes"): reasons.append(f"unmapped surface classes: {surface['unmapped_classes']}")
        if inspect_unready: reasons.append(f"surface classes with no live inspect route: {inspect_unready}")
        if unclassified_exec: reasons.append(
            "unrouted/unclassified executables: " + ", ".join(f"{e['root']}:{e['path']}" for e in unclassified_exec))
        return {"healthy": healthy, "unhealthy_reasons": reasons, "registry_errors": errors,
                "operational_commands": len(operational), "missing_providers": missing,
                "experimental_commands": len(experimental),
                "experimental_missing_providers": experimental_missing,
                "required_dependencies_missing": required_missing,
                "dependencies_available": sum(1 for item in dependencies if item["available"]),
                "dependencies_documented": len(dependencies),
                "frameworks_documented": len(reg.frameworks),
                "subsystems_documented": coverage["documented"],
                "subsystems_uncovered": coverage["uncovered"],
                "surface_audit_passed": surface["passed"],
                "surface_classes_unmapped": surface["unmapped_classes"],
                "surface_classes_inspect_unready": inspect_unready,
                "unclassified_executables": unclassified_exec,
                "documented_commands": len(reg.commands)}
    raise ValueError(f"unknown builtin operation: {name}")


def audit_event(rec: dict[str, Any]) -> None:
    append_jsonl(os.environ.get("ARC_CLI_EVENTS", "/srv/home-cloud/arc/cli-events.jsonl"), rec)


def dispatch(cmd: Command, args: list[str], reg: Registry, dry_run: bool, assume_yes: bool,
             json_mode: bool, approval_id: str | None = None, model: str | None = None,
             autonomous: bool = False, session_token: str | None = None) -> tuple[int, dict[str, Any]]:
    req = "REQ-" + uuid.uuid4().hex[:12]
    store: StateStore | None = StateStore()
    identity_error: PermissionError | None = None
    try:
        actor = identity(session_token, store)
    except PermissionError as exc:
        identity_error = exc
        actor = {"id": "unresolved", "role": "human", "seat": "", "seats": [], "session": "invalid"}
    model = model or model_identity()
    started = dt.datetime.now(dt.timezone.utc).isoformat(); t0 = time.monotonic()
    req_hash = request_hash(cmd.id, args, actor, model, reg.fingerprint)
    ok_avail, avail_reason = available(cmd)
    result: dict[str, Any] = {"schema": "arc.result/v1", "request_id": req, "command_id": cmd.id,
        "ok": False, "state": "validating", "effect": cmd.effect, "actor": actor,
        "model": model, "request_hash": req_hash, "started_at": started, "data": None,
        "evidence": [], "warnings": [], "error": None}
    rc = 0
    lock_key: str | None = None
    try:
        store.begin_request(req, req_hash, cmd.id, args, actor, model)
        if identity_error:
            raise identity_error
        validate_args(cmd, args)
        if cmd.effect != "observe" and not dry_run:
            scope = args[0] if args else cmd.id
            lock_key = cmd.raw.get("lock", f"{cmd.domain}:{scope}")
            store.acquire_lock(lock_key, req, actor["id"], int(cmd.raw.get("timeout", 600)) + 60)
        decision = authorize(cmd, actor, reg, model, autonomous, dry_run, assume_yes,
                             approval_id, req_hash, store)
        if lock_key:
            decision["lock"] = lock_key
        result["policy"] = decision
        _raw_argv = cmd.raw.get("argv", [])
        if any(isinstance(x, str) and re.search(r"\{\d+\}", x) for x in _raw_argv):
            # templated argv: {N} maps user arg N into the provider call (positionals -> flags).
            def _tmpl(x):
                return re.sub(r"\{(\d+)\}",
                              lambda m: args[int(m.group(1))] if int(m.group(1)) < len(args) else "", x)
            argv = ([expand(_tmpl(x)) for x in _raw_argv] +
                    [expand(x) for x in cmd.raw.get("suffix_argv", [])])
        else:
            argv = ([expand(x) for x in _raw_argv] + args +
                    [expand(x) for x in cmd.raw.get("suffix_argv", [])])
        if cmd.provider == "builtin" and cmd.raw.get("operation") in {"repo.task.check", "repo.task.run"}:
            argv = repo_task_argv(reg, args, cmd.operation == "repo.task.check")
        if cmd.id == "seat.acquire":
            if not 1 <= len(args) <= 2:
                raise ValueError("usage: seat acquire <seat> [ttl-seconds]")
            from .policy import enforce_seat_eligibility
            enforce_seat_eligibility(actor, args[0], cmd)  # org chart: only your allowed/failover seats
            argv = [expand(x) for x in cmd.raw.get("argv", [])] + [args[0], actor["id"]] + args[1:]
        elif cmd.id == "seat.release":
            if len(args) != 1:
                raise ValueError("usage: seat release <seat>")
            argv = [expand(x) for x in cmd.raw.get("argv", [])] + [args[0], actor["id"]]
        # Input and policy gates deliberately precede provider discovery: unavailable tooling
        # must never mask an approval denial, malformed input, or seat violation. A dry run can
        # also prove an observe command's argv on a review host where its Linux provider is absent.
        if dry_run and (cmd.effect != "observe" or not ok_avail):
            result.update(ok=True, state="dry-run", data={"argv": argv, "would_execute": True})
            if not ok_avail:
                result["warnings"].append(f"provider unavailable on this host: {avail_reason}")
        elif cmd.provider == "builtin" and cmd.operation == "intent.execute":
            if not args: raise ValueError("usage: do <natural-language intent>")
            plan = rank_intent(reg, " ".join(args), model)
            selected = plan.get("selected")
            if not selected:
                result.update(ok=True, state="planned", data=plan)
                result["warnings"].append("intent is ambiguous; choose a candidate explicitly")
            elif selected["effect"] != "observe":
                result.update(ok=True, state="planned", data=plan)
                result["warnings"].append(
                    f"natural intent cannot infer arguments for {selected['effect']} action; execute `{selected['path']}` explicitly"
                )
            else:
                target = reg.by_id[selected["command_id"]]
                nested_rc, nested = dispatch(target, [], reg, False, assume_yes, True,
                                             approval_id, model, autonomous, session_token)
                rc = nested_rc
                result.update(ok=nested["ok"], state=nested["state"],
                              data={"plan": plan, "execution": nested})
                if nested_rc: result["error"] = nested.get("error")
        elif cmd.provider == "builtin" and cmd.operation in {"repo.task.check", "repo.task.run"}:
            p = subprocess.run(argv, text=True, capture_output=True,
                               timeout=int(cmd.raw.get("timeout", 3600)), env=command_env(cmd))
            result["data"] = {"argv": argv, "stdout": p.stdout[-100_000:], "stderr": p.stderr[-100_000:]}
            if p.returncode not in cmd.raw.get("success_codes", [0]):
                raise RuntimeError(f"registered repository task exited {p.returncode}")
            result.update(ok=True, state="completed")
            if cmd.raw.get("evidence"):
                result["evidence"].append({"kind": cmd.evidence, "provider_exit": p.returncode})
        elif cmd.provider == "builtin":
            result.update(ok=True, state="completed",
                          data=builtin(cmd.operation, reg, args, store, actor, model))
        else:
            if not ok_avail:
                raise RuntimeError(avail_reason)
            capture = json_mode or cmd.raw.get("capture", False)
            p = subprocess.run(argv, text=True, capture_output=capture,
                               cwd=expand(cmd.raw["cwd"]) if cmd.raw.get("cwd") else None,
                               timeout=int(cmd.raw.get("timeout", 600)), env=command_env(cmd))
            if capture:
                result["data"] = {"stdout": p.stdout, "stderr": p.stderr}
            success_codes = cmd.raw.get("success_codes", [0])
            if p.returncode not in success_codes:
                raise RuntimeError(f"provider exited {p.returncode}")
            result.update(ok=True, state="completed")
            if cmd.raw.get("evidence"):
                result["evidence"].append({"kind": cmd.evidence, "provider_exit": p.returncode})
        if result["ok"] and result["state"] != "dry-run" and cmd.raw.get("evidence") and not result["evidence"]:
            result["evidence"].append({"kind": cmd.evidence, "request_id": req})
    except PermissionError as exc:
        rc = 4; result.update(state="approval-required" if "approval" in str(exc) else "unauthorized", error=str(exc))
    except LockConflict as exc:
        rc = 5; result.update(state="conflict", error=str(exc))
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        rc = 7; result.update(state="failed", error=error_text(exc))
    except Exception as exc:
        # A provider bug must never strand a lease or escape as an ungoverned
        # traceback. Preserve a bounded diagnostic in the durable result.
        rc = 7; result.update(state="failed", error=f"unexpected provider error: {type(exc).__name__}: {error_text(exc)}")
    result["duration_ms"] = round((time.monotonic() - t0) * 1000)
    # A stable freshness/trust contract exists for every command, including
    # providers which predate the factory observability helpers.
    result["trust"] = {"source": "arc-cli-ledger", "fetched_at": started,
                       "state": "live" if result["ok"] else "unavailable",
                       "permission": "governed-command", "error": result.get("error")}
    if store:
        try:
            if lock_key:
                store.release_lock(lock_key, req)
            store.finish_request(req, result["state"], result)
            store.event("command.finished", {k: result[k] for k in
                        ("command_id", "ok", "state", "effect", "actor", "model", "duration_ms", "error")}, req)
        finally:
            store.close()
    audit_event({k: result[k] for k in ("request_id", "command_id", "ok", "state", "effect", "actor", "started_at", "duration_ms", "error")})
    return rc, result
