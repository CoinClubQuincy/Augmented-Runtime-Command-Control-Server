#!/usr/bin/env python3
"""Safe, bounded Factory OS collectors.

Collectors are deliberately *observers*.  They report a compact redacted
snapshot and source freshness; they never tail unbounded logs, execute a
repair, or expose credentials.  The graph projector owns persistence.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Callable
try:
    from arc_cli.procenv import DOCKER_ENV, child_env
except ImportError:  # run directly as a script
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from arc_cli.procenv import DOCKER_ENV, child_env


ROOT = Path("/srv/home-cloud/arc")
STATE = Path(os.environ.get("ARC_CLI_STATE", Path.home() / ".local/state/arc/cli.sqlite3"))
AWS_SNAPSHOT = Path(os.environ.get("ARC_AWS_SNAPSHOT", ROOT / "aws-topology.json"))
OUT = Path(os.environ.get("ARC_DATA_PLANE_SNAPSHOT", ROOT / "data-plane.json"))


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _run(argv: list[str], timeout: int = 5) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, text=True, capture_output=True, timeout=timeout,
                           env=child_env((*DOCKER_ENV, "GH_CONFIG_DIR", "GH_HOST")))
        return p.returncode, p.stdout[:16_000], p.stderr[:1_000]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def _result(source: str, state: str, data: dict[str, Any] | None = None,
            error: str | None = None, permission: str = "local-read") -> dict[str, Any]:
    return {"id": source, "state": state, "fetched_at": now(), "permission": permission,
            "data": data or {}, "error": error}


def ledger() -> dict[str, Any]:
    if not STATE.exists():
        return _result("arc-ledger", "unavailable", error=f"missing {STATE}")
    try:
        db = sqlite3.connect(f"file:{STATE}?mode=ro", uri=True, timeout=3)
        requests = db.execute("SELECT state,count(*) FROM requests GROUP BY state").fetchall()
        events = db.execute("SELECT count(*) FROM events").fetchone()[0]
        agents = db.execute("SELECT count(*) FROM factory_agents").fetchone()[0]
        jobs = db.execute("SELECT state,count(*) FROM factory_jobs GROUP BY state").fetchall()
        db.close()
        return _result("arc-ledger", "live", {"requests": dict(requests), "events": events,
                                                 "agents": agents, "jobs": dict(jobs)})
    except (OSError, sqlite3.Error) as exc:
        return _result("arc-ledger", "unavailable", error=str(exc))


def swarm() -> dict[str, Any]:
    rc, stdout, stderr = _run(["docker", "service", "ls", "--format", "{{.Name}} {{.Replicas}}"])
    if rc:
        return _result("swarm", "unavailable", error=stderr or "docker service ls failed")
    rows = [line.split(maxsplit=1) for line in stdout.splitlines() if line.strip()]
    degraded = [name for name, replicas in rows if "/" in replicas and replicas.split("/", 1)[0] != replicas.split("/", 1)[1]]
    return _result("swarm", "live" if not degraded else "degraded",
                   {"services": len(rows), "under_replicated": degraded})


def host() -> dict[str, Any]:
    try:
        load = Path("/proc/loadavg").read_text().split()[:3]
        stat = os.statvfs("/")
        free = stat.f_bavail * stat.f_frsize
        total = stat.f_blocks * stat.f_frsize
        return _result("host", "live", {"load_1_5_15": load, "root_disk": {"bytes_total": total, "bytes_free": free,
                       "percent_used": round(100 * (1 - free / total), 1) if total else None}})
    except OSError as exc:
        return _result("host", "unavailable", error=str(exc))


def aws() -> dict[str, Any]:
    try:
        raw = json.loads(AWS_SNAPSHOT.read_text())
        generated = dt.datetime.fromisoformat(raw["generated_at"].replace("Z", "+00:00"))
        age = (dt.datetime.now(dt.timezone.utc) - generated).total_seconds()
        state = "live" if age <= 300 else "cached" if age <= 900 else "stale"
        return _result("aws-topology", state, {"generated_at": raw["generated_at"], "age_seconds": round(age),
                     "summary": raw.get("summary", {}), "nodes": len(raw.get("nodes", []))}, permission="AWS read-only snapshot")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        return _result("aws-topology", "unavailable", error=str(exc), permission="AWS read-only snapshot")


def github() -> dict[str, Any]:
    gh = shutil.which("gh")
    if not gh:
        return _result("github", "unavailable", error="gh not installed", permission="GitHub metadata")
    rc, stdout, stderr = _run([gh, "auth", "status"], timeout=8)
    # gh writes authenticated account data to stderr; preserve only state, not tokens.
    text = (stdout + stderr).lower()
    return _result("github", "live" if rc == 0 else "unavailable", {"authenticated": rc == 0,
                   "workflow_access": "workflow" in text if rc == 0 else False},
                   None if rc == 0 else (stderr or "GitHub auth unavailable"), "GitHub metadata")


def observability() -> dict[str, Any]:
    rc, stdout, stderr = _run(["docker", "service", "ls", "--format", "{{.Name}} {{.Replicas}}"])
    if rc:
        return _result("observability", "unavailable", error=stderr or "Docker unavailable")
    wanted = ("observability_prometheus", "observability_loki", "observability_grafana", "observability_promtail")
    status = {name: next((line.split()[-1] for line in stdout.splitlines() if line.startswith(name + " ")), "missing") for name in wanted}
    degraded = [name for name, replicas in status.items() if replicas != "1/1"]
    return _result("observability", "live" if not degraded else "degraded", {"services": status, "degraded": degraded})


COLLECTORS: dict[str, Callable[[], dict[str, Any]]] = {
    "arc-ledger": ledger, "host": host, "swarm": swarm, "observability": observability,
    "aws-topology": aws, "github": github,
}


def collect() -> dict[str, Any]:
    rows = [fn() for fn in COLLECTORS.values()]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    return {"schema": "arc.data-plane/v1", "generated_at": now(), "sources": rows,
            "summary": {"total": len(rows), "states": counts,
                        "healthy": all(row["state"] in {"live", "cached"} for row in rows)}}


def write_snapshot(document: dict[str, Any]) -> Path:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n")
    os.chmod(tmp, 0o640)
    tmp.replace(OUT)
    return OUT


if __name__ == "__main__":
    document = collect(); write_snapshot(document); print(json.dumps(document, indent=2))
