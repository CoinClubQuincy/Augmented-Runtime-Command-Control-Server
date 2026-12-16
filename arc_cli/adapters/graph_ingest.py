#!/usr/bin/env python3
"""Idempotently project ARC state and safe source snapshots into Postgres.

This is the one-way data-plane bridge.  It has no execute capability and treats
an unavailable collector as evidence, never as a healthy empty result.
"""
from __future__ import annotations
import base64, datetime as dt, hashlib, json, os, sqlite3, subprocess
from pathlib import Path
from typing import Any
try:
    from arc_cli.procenv import DOCKER_ENV, child_env
except ImportError:  # run directly as a script
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from arc_cli.procenv import DOCKER_ENV, child_env

from collectors import collect, write_snapshot

SQLITE = Path(os.environ.get("ARC_CLI_STATE", Path.home()/".local/state/arc/cli.sqlite3"))
CONTAINER = os.environ.get("ARC_POSTGRES_CONTAINER", "home-cloud_postgres")

def q(value: object) -> str: return base64.b64encode(json.dumps(value, separators=(",", ":"), default=str).encode()).decode()
def s(value: object) -> str: return str(value).replace("'", "''")
def oid(prefix: str, value: str) -> str: return f"{prefix}:{value}"

def psql(sql: str) -> None:
    ids = subprocess.check_output(["docker","ps","--filter",f"name={CONTAINER}","--format","{{.ID}}"], text=True, env=child_env(DOCKER_ENV)).strip().splitlines()
    if not ids: raise RuntimeError(f"Postgres container {CONTAINER} unavailable")
    subprocess.run(["docker","exec","-i",ids[0],"psql","-v","ON_ERROR_STOP=1","-U","home_cloud","-d","home_cloud"], input=sql, text=True, check=True, capture_output=True, env=child_env(DOCKER_ENV))

def upsert_object(stmts: list[str], object_id: str, kind: str, state: str, owner: str | None,
                  source: str, data: dict[str, Any], created_at: str, updated_at: str, freshness: str="live") -> None:
    stmts.append("INSERT INTO arc_factory.objects(id,kind,state,owner_id,source,freshness,data,created_at,updated_at) VALUES "
      f"('{s(object_id)}','{s(kind)}','{s(state)}',{('NULL' if not owner else chr(39)+s(owner)+chr(39))},'{s(source)}','{s(freshness)}',convert_from(decode('{q(data)}','base64'),'utf8')::jsonb,'{s(created_at)}','{s(updated_at)}') "
      "ON CONFLICT(id) DO UPDATE SET state=EXCLUDED.state,owner_id=EXCLUDED.owner_id,freshness=EXCLUDED.freshness,data=EXCLUDED.data,updated_at=EXCLUDED.updated_at,revision=arc_factory.objects.revision+1;")

def event(stmts: list[str], key: str, object_id: str | None, kind: str, actor: str, source: str, payload: dict[str, Any], occurred_at: str, request_id: str="", freshness: str="live") -> None:
    stmts.append("INSERT INTO arc_factory.events(event_key,object_id,kind,actor_id,request_id,source,freshness,payload,occurred_at) VALUES "
      f"('{s(key)}',{('NULL' if not object_id else chr(39)+s(object_id)+chr(39))},'{s(kind)}','{s(actor)}','{s(request_id)}','{s(source)}','{s(freshness)}',convert_from(decode('{q(payload)}','base64'),'utf8')::jsonb,'{s(occurred_at)}') ON CONFLICT(event_key) DO NOTHING;")

def factory_rows(db: sqlite3.Connection, stmts: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    specs = [
      ("factory_agents", "AGT", "agent", "id", "state", None),
      ("factory_plans", "PLN", "plan", "id", "state", "created_by"),
      ("factory_plan_steps", "STP", "plan-step", "id", "state", "owner_id"),
      ("factory_work_offers", "OFR", "work-offer", "id", "state", "claimed_by"),
      ("factory_jobs", "JOB", "job", "id", "state", "assigned_to"),
      ("factory_handoffs", "HOF", "handoff", "id", "state", "to_agent"),
      ("factory_halts", "HLT", "halt", "scope", "state", "created_by"),
      ("factory_capabilities", "CAP", "capability", "id", None, "agent_id"),
      ("factory_job_receipts", "JRC", "job-receipt", "id", "state", "verifier"),
      ("factory_ownerships", "OWN", "ownership", "resource_id", "classification", "owner_id"),
      ("factory_freezes", "FRZ", "maintenance-freeze", "scope", None, "created_by"),
      ("factory_agent_events", "AEV", "agent-event", "id", "kind", "agent_id"),
    ]
    for table, prefix, kind, pk, state_field, owner_field in specs:
        try: rows = [dict(r) for r in db.execute(f"SELECT * FROM {table}")]
        except sqlite3.Error: rows = []
        counts[table] = len(rows)
        for row in rows:
            created = row.get("created_at") or row.get("updated_at") or dt.datetime.now(dt.timezone.utc).isoformat()
            updated = row.get("updated_at") or created
            state = row.get(state_field, "active") if state_field else ("revoked" if row.get("revoked_at") else "active")
            object_id = oid(prefix, str(row[pk]))
            upsert_object(stmts, object_id, kind, state, row.get(owner_field) if owner_field else None, "arc-state", row, created, updated)
            signature = hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()[:20]
            event(stmts, f"arc-state:{table}:{row[pk]}:{signature}", object_id, f"{kind}.observed", row.get(owner_field) or "system", "arc-state", row, updated)
    return counts

def main() -> int:
    if not SQLITE.exists(): raise SystemExit(f"ledger missing: {SQLITE}")
    db=sqlite3.connect(SQLITE); db.row_factory=sqlite3.Row
    requests=[dict(r) for r in db.execute("SELECT * FROM requests ORDER BY created_at")]
    events=[dict(r) for r in db.execute("SELECT * FROM events ORDER BY seq")]
    document=collect(); write_snapshot(document)
    stmts=["BEGIN;"]
    for row in requests:
        obj={"command_id":row["command_id"],"state":row["state"],"args":json.loads(row["args_json"]),"actor":json.loads(row["actor_json"]),"model":row["model"],"result":json.loads(row["result_json"]) if row["result_json"] else None}
        upsert_object(stmts, oid("REQ",row["id"]), "request", row["state"], obj["actor"].get("id"), "arc-cli", obj, row["created_at"], row["finished_at"] or row["created_at"])
    for row in events:
        payload=json.loads(row["payload_json"]); event(stmts, f"arc-cli:{row['seq']}", oid("REQ",row["request_id"]) if row["request_id"] else None, row["kind"], payload.get("actor",{}).get("id","system"), "arc-cli", payload, row["occurred_at"], row["request_id"] or "")
    counts=factory_rows(db, stmts)
    for source in document["sources"]:
        source_id=oid("SRC",source["id"])
        upsert_object(stmts, source_id, "data-source", source["state"], None, "factory-data-plane", source, source["fetched_at"], source["fetched_at"], source["state"])
        stmts.append("INSERT INTO arc_factory.source_snapshots(source_id,observed_at,state,freshness,payload) VALUES "
          f"('{s(source['id'])}','{s(source['fetched_at'])}','{s(source['state'])}','{s(source['state'])}',convert_from(decode('{q(source)}','base64'),'utf8')::jsonb) ON CONFLICT(source_id,observed_at) DO NOTHING;")
        signature=hashlib.sha256(json.dumps(source, sort_keys=True).encode()).hexdigest()[:20]
        event(stmts, f"factory-source:{source['id']}:{signature}", source_id, "source.observed", "factory-collector", "factory-data-plane", source, source["fetched_at"], freshness=source["state"])
    cursor={"requests":len(requests),"events":len(events),"factory":counts,"sources":len(document["sources"]),"snapshot":str(Path(os.environ.get("ARC_DATA_PLANE_SNAPSHOT", "/srv/home-cloud/arc/data-plane.json")))}
    stmts.append("INSERT INTO arc_factory.adapter_cursors(adapter,cursor,status,last_success_at,last_error,updated_at) VALUES "
      f"('arc-data-plane',convert_from(decode('{q(cursor)}','base64'),'utf8')::jsonb,'healthy',now(),NULL,now()) ON CONFLICT(adapter) DO UPDATE SET cursor=EXCLUDED.cursor,status=EXCLUDED.status,last_success_at=EXCLUDED.last_success_at,last_error=NULL,updated_at=now();")
    stmts.append("COMMIT;")
    psql("\n".join(stmts)); db.close()
    print(json.dumps({"schema":"arc.graph.ingest/v2","requests":len(requests),"events":len(events),"factory":counts,"sources":len(document["sources"]),"at":dt.datetime.now(dt.timezone.utc).isoformat()}))
    return 0
if __name__ == "__main__": raise SystemExit(main())
