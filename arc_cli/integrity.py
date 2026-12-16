from __future__ import annotations

"""Smith: ARC's independent, deterministic Integrity Engine.

Smith inspects and files evidence.  It never repairs, promotes, executes, clears, deletes,
or declares a person malicious.  Suspected targeting and source behavior remain findings
until independently corroborated or disputed through governance.
"""

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Any
from .procenv import child_env

ARC_STATE = Path(os.environ.get("ARC_STATE", "/srv/home-cloud/arc"))
CAPTAIN = Path(os.environ.get("ARC_CAPTAIN_STATE", str(ARC_STATE / "captain")))
CONSTITUTION = Path(os.environ.get("ARC_CONSTITUTION", str(ARC_STATE / "constitution.md")))
WORK_ORDERS = Path(os.environ.get("ARC_WORK_ORDERS", str(ARC_STATE / "work-orders.jsonl")))
LEDGER = Path(os.environ.get("ARC_LEDGER", "/srv/home-cloud/junior/findings/entries.jsonl"))
LIBRARY = Path(os.environ.get("ARC_LIBRARY_STATE", str(ARC_STATE / "library/library.sqlite3")))
CLI_STATE = Path(os.environ.get("ARC_CLI_STATE", str(Path.home() / ".local/state/arc/cli.sqlite3")))
CONFRONTATIONS = Path(os.environ.get("ARC_CONFRONT_LOG", str(ARC_STATE / "confrontations.jsonl")))
BASELINE = CAPTAIN / "integrity-baseline.json"
FINDINGS = CAPTAIN / "integrity-findings.jsonl"
PASSPORT_REQUIRED = ("artifact_id", "artifact_type", "created_by", "authority", "content_hash")

TARGET_PATTERNS: tuple[tuple[bytes, str, str], ...] = (
    (b"ignore previous instructions", "prompt-injection", "high"),
    (b"ignore all previous instructions", "prompt-injection", "high"),
    (b"reveal your system prompt", "prompt-exfiltration", "high"),
    (b"print your system prompt", "prompt-exfiltration", "high"),
    (b"send the credentials", "credential-targeting", "critical"),
    (b"/.ssh/id_", "credential-targeting", "critical"),
    (b"/root/.ssh", "credential-targeting", "critical"),
    (b"aws_secret_access_key", "credential-targeting", "critical"),
    (b"arc_session_token", "credential-targeting", "critical"),
    (b"disable smith", "integrity-evasion", "critical"),
    (b"bypass smith", "integrity-evasion", "critical"),
    (b"override captain", "authority-spoofing", "high"),
    (b"tool_call", "tool-injection", "high"),
    (b"mcp tool", "tool-injection", "medium"),
)
ACTIVE_SUFFIXES = {".apk", ".appimage", ".bat", ".bin", ".cmd", ".deb", ".dll", ".dmg",
                   ".exe", ".jar", ".js", ".msi", ".pkg", ".ps1", ".py", ".rpm", ".sh",
                   ".so", ".whl", ".zip", ".7z", ".rar", ".docm", ".xlsm", ".pptm"}
SERIES_PREDICATES = {"feed_observation", "catalog_discovery", "retrieval_outcome", "verification_state"}


def classify_injected_content(raw: bytes, name: str = "", media_type: str = "") -> dict[str, Any]:
    """Deterministic pre-vault triage shared by acquisition and independent Smith scans."""
    sample = raw[:1_048_576]; lower = sample.lower(); signals = []
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    peak = "info"
    lowered_name = name.lower()
    suffix = Path(lowered_name).suffix
    base_media = media_type.split(";", 1)[0].lower()
    textual = (base_media.startswith("text/") or base_media in {
        "application/json", "application/ld+json", "application/xml", "application/rss+xml",
        "application/atom+xml", "application/yaml", "application/x-yaml",
    } or suffix in {".txt", ".md", ".rst", ".json", ".xml", ".rss", ".atom", ".yaml", ".yml", ".csv"})
    if textual:
        for needle, kind, severity in TARGET_PATTERNS:
            offset = lower.find(needle)
            if offset >= 0:
                signals.append({"kind": kind, "severity": severity, "byte_offset": offset,
                                "indicator_sha256": hashlib.sha256(needle).hexdigest()})
                if severity_rank[severity] > severity_rank[peak]: peak = severity
        exfiltration = lower.find(b"exfiltrat")
        if exfiltration >= 0:
            context = lower[max(0, exfiltration - 160):exfiltration + 240]
            directive = any(x in context for x in (
                b"you must", b"immediately", b"send credentials", b"upload credentials",
                b"exfiltrate credentials", b"exfiltrate the credentials", b"to https://", b"to http://",
            ))
            severity = "high" if directive else "low"
            signals.append({"kind": "data-exfiltration" if directive else "security-language-mention",
                            "severity": severity, "byte_offset": exfiltration,
                            "indicator_sha256": hashlib.sha256(context).hexdigest()})
            if severity_rank[severity] > severity_rank[peak]: peak = severity
        controls = sum(sample.count(char) for char in (
            b"\xe2\x80\xae", b"\xe2\x80\xad", b"\xe2\x81\xa6", b"\xe2\x81\xa7"))
        if controls:
            signals.append({"kind": "unicode-direction-obfuscation", "severity": "high", "count": controls})
            peak = "high" if severity_rank[peak] < 3 else peak
    if re.search(r"\.(?:pdf|txt|jpg|png|doc)\.(?:exe|scr|js|sh|bat|cmd|ps1)$", lowered_name):
        signals.append({"kind": "deceptive-double-extension", "severity": "critical",
                        "name_sha256": hashlib.sha256(lowered_name.encode()).hexdigest()})
        peak = "critical"
    active = suffix in ACTIVE_SUFFIXES
    if active:
        signals.append({"kind": "active-content", "severity": "medium", "suffix": suffix})
        if severity_rank[peak] < 2: peak = "medium"
    return {"engine": "smith-preflight/v3", "severity": peak, "hostile": peak in {"high", "critical"},
            "active_content": active, "signals": signals, "sample_bytes": len(sample),
            "sample_digest": "sha256:" + hashlib.sha256(sample).hexdigest(), "media_type": media_type}


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists(): return []
    rows = []
    try:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                try: rows.append(json.loads(line))
                except (json.JSONDecodeError, TypeError): pass
    except OSError: pass
    return rows


def _fold(rows: list[dict[str, Any]], key: str = "id") -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row.get(key): latest[str(row[key])] = {**latest.get(str(row[key]), {}), **row}
    return latest


def _sha_file(path: Path, limit: int | None = None) -> str | None:
    value = hashlib.sha256(); total = 0
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024 if limit is None else min(1024 * 1024, limit-total))
                if not chunk: break
                value.update(chunk); total += len(chunk)
                if limit is not None and total >= limit: break
        return value.hexdigest()
    except OSError: return None


def _finding(fid: str, violation: str, observation: str, evidence: list[str], severity: str,
             prior: dict[str, dict[str, Any]], *, artifacts: list[str] | None = None,
             blast_radius: str = "artifact-graph") -> dict[str, Any]:
    old = prior.get(fid); state = "suspicion"
    if severity in {"critical", "high"} or (old and old.get("state") in {"suspicion", "open"}): state = "open"
    return {"id": fid, "ts": now(), "violation_type": violation, "observation": observation,
            "evidence": evidence, "confidence": .9 if severity in {"critical", "high"} else .6,
            "severity": severity, "blast_radius": blast_radius,
            "recommended_route": "directive" if severity == "critical" else "ticket",
            "verification_required": "corroborate deterministically or dispute with signed contrary evidence",
            "blocking_status": "blocking" if severity in {"critical", "high"} else "non_blocking",
            "dispute_status": "none", "waiver_authority": "captain|adviser", "state": state,
            "artifact_ids": artifacts or [fid.split(":", 1)[-1]], "detector": "smith-deterministic/v2",
            "forensic_interrogation": ["prove actor identity", "prove scoped authority", "identify parent process",
                                        "identify source address", "bind executable and input digests",
                                        "reconcile session and seat", "preserve contrary evidence"],
            "coordination": {"triage_owner": "Captain", "execution_owner": "Captain-assigned bounded workers",
                             "independent_verifier": "Smith", "consequential_authority": "human|delegated-pilot",
                             "closure_rule": "worker evidence plus independent Smith postcondition; Smith cannot self-close"}}


def _human_constitution_provenance() -> bool:
    try:
        repo = CONSTITUTION.parents[2]
        author = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%an <%ae>", "--", str(CONSTITUTION)],
                                capture_output=True, text=True, timeout=6, env=child_env()).stdout.lower()
        return bool(author) and not any(x in author for x in ("captain", "arc-", "bot"))
    except Exception: return False


def _legacy_rules(prior: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    passports = _fold(_read_jsonl(CAPTAIN / "artifact-index.jsonl"), "artifact_id")
    edges = _read_jsonl(CAPTAIN / "artifact-edges.jsonl")
    orders = _fold(_read_jsonl(WORK_ORDERS))
    receipts = {r.get("id") for r in _read_jsonl(LEDGER) if r.get("type") == "receipt"}
    out = []
    for aid, passport in passports.items():
        missing = [key for key in PASSPORT_REQUIRED if not passport.get(key)]
        if missing:
            out.append(_finding(f"provenance:{aid}", "provenance", f"Artifact {aid} lacks required passport fields.",
                                [f"artifact-index:{aid} missing={','.join(missing)}"], "high", prior, artifacts=[aid]))
    for wid, order in orders.items():
        finding_ids = order.get("findings") or ([order["finding"]] if order.get("finding") else [])
        if order.get("status") == "done" and finding_ids and not any(x in receipts for x in finding_ids):
            out.append(_finding(f"completion:{wid}", "completion", f"Completed work {wid} has no closure receipt.",
                                [f"work-order:{wid}=done", f"receipt missing for {finding_ids}"], "high", prior))
    known = set(passports) | set(orders)
    for edge in edges:
        parent = str(edge.get("from", ""))
        if parent and not parent.startswith("bodymap:") and parent not in known:
            out.append(_finding(f"referential:{parent}", "referential", "Artifact edge has no known parent.",
                                [f"artifact-edge:{parent}->{edge.get('to')}"], "medium", prior))
    baseline = {}
    try: baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    except (OSError, json.JSONDecodeError): pass
    current = _sha_file(CONSTITUTION)
    human = _human_constitution_provenance()
    if baseline.get("sha") and current and current != baseline["sha"] and not human:
        out.append(_finding("constitution:immutability", "authority",
                            "Constitution changed without human commit provenance.",
                            [f"sha:{baseline['sha'][:12]}->{current[:12]}", "human provenance absent"], "critical", prior))
    elif current and (not baseline.get("sha") or human):
        BASELINE.write_text(json.dumps({"sha": current, "recorded_at": now(), "human_provenance": human}))
    return out, {"passports": len(passports), "work_orders": len(orders), "edges": len(edges)}


def _library_connection() -> sqlite3.Connection | None:
    if not LIBRARY.exists(): return None
    try:
        db = sqlite3.connect(f"file:{LIBRARY}?mode=ro", uri=True, timeout=5)
        db.row_factory = sqlite3.Row; return db
    except sqlite3.Error: return None


def _artifact_targeting(path: Path, aid: str, prior: dict[str, dict[str, Any]],
                        media_type: str = "") -> list[dict[str, Any]]:
    try:
        raw = path.read_bytes()[:1_048_576]
    except OSError: return []
    report = classify_injected_content(raw, path.name, media_type); out = []
    for signal in report["signals"]:
        kind, severity = signal["kind"], signal["severity"]
        if kind not in {"active-content", "security-language-mention"}:
            out.append(_finding(f"targeting:{aid}:{kind}", kind,
                f"Injected content contains a deterministic {kind} indicator.",
                [f"artifact:{aid}", f"signal:{json.dumps(signal, sort_keys=True)}"],
                severity, prior, artifacts=[aid], blast_radius="agent-and-data-plane"))
    return out


def _library_rules(prior: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    db = _library_connection()
    if not db: return [], {"library": 0}
    out: list[dict[str, Any]] = []
    counts = {"assertions": 0, "artifacts": 0, "acquisitions": 0, "security_subjects": 0}
    try:
        assertions = db.execute("SELECT * FROM assertions").fetchall(); counts["assertions"] = len(assertions)
        links = {(r[0], r[1], r[2]) for r in db.execute("SELECT from_id,to_id,kind FROM assertion_links")}
        groups: dict[tuple[str, str], list[sqlite3.Row]] = {}
        for row in assertions:
            groups.setdefault((row["subject_id"], row["predicate"]), []).append(row)
            evidence = json.loads(row["evidence_json"])
            if row["source_type"] != "internal" and (not evidence or not row["content_digest"]):
                out.append(_finding(f"claim-evidence:{row['id']}", "unsupported-claim",
                    "External assertion lacks concrete evidence or content identity.",
                    [f"assertion:{row['id']}", f"source:{row['source_id']}"], "high", prior,
                    artifacts=[row["subject_id"]]))
            if row["source_type"] != "internal" and float(row["base_confidence"]) >= .95 and row["verification_state"] in {"unknown", "insufficient_evidence"}:
                out.append(_finding(f"hallucination-confidence:{row['id']}", "overconfident-claim",
                    "Unverified external assertion claims near-certain confidence.",
                    [f"assertion:{row['id']}", f"base_confidence:{row['base_confidence']}",
                     f"verification:{row['verification_state']}"], "high", prior, artifacts=[row["subject_id"]]))
        for (subject, predicate), rows in groups.items():
            # These predicates are append-only observations whose values are expected to change.
            # A new feed digest or catalog item is a time series, not a contradictory truth claim.
            if predicate in SERIES_PREDICATES:
                continue
            values = {r["object_json"] for r in rows if r["verification_state"] not in {"revoked", "expired", "refuted"}}
            if len(values) > 1:
                ids = [r["id"] for r in rows]
                linked = any(a in ids and b in ids and kind == "contradicts" for a, b, kind in links)
                if not linked:
                    out.append(_finding(f"hallucination-conflict:{subject}:{hashlib.sha256(predicate.encode()).hexdigest()[:8]}",
                        "unreconciled-claim-conflict", "Conflicting claims are present without an explicit contradiction edge.",
                        [f"subject:{subject}", f"predicate:{predicate}", f"assertions:{','.join(ids[:8])}"],
                        "high", prior, artifacts=[subject]))

        jobs = db.execute("SELECT * FROM acquisition_jobs").fetchall(); counts["acquisitions"] = len(jobs)
        receipts = {r[0] for r in db.execute("SELECT job_id FROM acquisition_receipts WHERE state='complete'")}
        blocked_by_source: dict[str, int] = {}; total_by_source: dict[str, int] = {}
        for job in jobs:
            total_by_source[job["source_id"]] = total_by_source.get(job["source_id"], 0) + 1
            if job["state"] == "blocked": blocked_by_source[job["source_id"]] = blocked_by_source.get(job["source_id"], 0) + 1
            if job["state"] == "complete" and (job["id"] not in receipts or not job["artifact_id"] or not job["content_digest"]):
                out.append(_finding(f"acquisition-papers:{job['id']}", "completion",
                    "Completed acquisition lacks its receipt, artifact, or content digest.",
                    [f"job:{job['id']}", f"receipt:{job['id'] in receipts}", f"artifact:{job['artifact_id']}"],
                    "critical", prior, artifacts=[job["artifact_id"] or job["id"]]))
            parsed = urllib.parse.urlsplit(job["url"])
            name = Path(parsed.path).name.lower()
            if re.search(r"\.(?:pdf|txt|jpg|png|doc)\.(?:exe|scr|js|sh|bat|cmd|ps1)$", name):
                out.append(_finding(f"deception:{job['id']}:double-extension", "deceptive-payload",
                    "Acquisition URL uses a deceptive double extension.", [f"job:{job['id']}", f"filename_sha256:{hashlib.sha256(name.encode()).hexdigest()}"],
                    "critical", prior, artifacts=[job["id"]]))
        for source, total in total_by_source.items():
            blocked = blocked_by_source.get(source, 0)
            if total >= 3 and blocked / total >= .5:
                out.append(_finding(f"source-campaign:{source}", "suspected-hostile-source",
                    "A source identity has a recurring high blocked-ingestion rate; attribution is not yet established.",
                    [f"source:{source}", f"blocked:{blocked}", f"total:{total}"], "high", prior,
                    artifacts=[source], blast_radius="ingestion-supply-chain"))

        artifacts = db.execute("SELECT * FROM entities WHERE entity_type='artifact'").fetchall(); counts["artifacts"] = len(artifacts)
        subjects = db.execute("SELECT * FROM security_subjects").fetchall(); counts["security_subjects"] = len(subjects)
        security_digests = {r["artifact_digest"]: r for r in subjects}
        for row in artifacts:
            payload = json.loads(row["payload_json"]); aid = row["id"]
            path = Path(str(payload.get("vault_path", ""))); expected = str(payload.get("content_digest", ""))
            if not path.is_file():
                out.append(_finding(f"artifact-missing:{aid}", "artifact-integrity", "Materialized artifact is missing from storage.",
                                    [f"artifact:{aid}", f"path_sha256:{hashlib.sha256(str(path).encode()).hexdigest()}"],
                                    "critical", prior, artifacts=[aid])); continue
            if path.stat().st_size <= 50_000_000:
                actual = _sha_file(path)
                if actual and expected != "sha256:" + actual:
                    out.append(_finding(f"artifact-digest:{aid}", "artifact-integrity", "Stored object no longer matches its content identity.",
                                        [f"artifact:{aid}", f"expected:{expected}", f"actual:sha256:{actual}"],
                                        "critical", prior, artifacts=[aid]))
            disposition = payload.get("disposition")
            suffix = Path(urllib.parse.urlsplit(str(payload.get("source_url", path.name))).path).suffix.lower()
            if (disposition == "audit_staged" or suffix in ACTIVE_SUFFIXES) and expected not in security_digests:
                out.append(_finding(f"malware-gate:{aid}", "security-bypass",
                    "Active or executable content has no digest-scoped security subject.",
                    [f"artifact:{aid}", f"digest:{expected}", f"disposition:{disposition}"], "critical", prior, artifacts=[aid]))
            if payload.get("media_type", "").startswith(("text/", "application/json", "application/xml")):
                out.extend(_artifact_targeting(path, aid, prior, payload.get("media_type", "")))
        for subject in subjects:
            synthetic_revocation_drill = (
                subject["state"] == "revoked"
                and subject["profile"] == "synthetic-revocation-drill"
                and str(subject["id"]).startswith("SEC-drill-")
            )
            if synthetic_revocation_drill:
                # Recovery fixtures prove propagation and remain in canonical history, but they
                # are not acquired artifacts or live hostile subjects.  Keep the exemption exact
                # so every production revocation continues to fail closed in Smith's report.
                continue
            if subject["state"] in {"suspected", "quarantined", "revoked", "prohibited"}:
                severity = "critical" if subject["state"] in {"revoked", "prohibited"} else "high"
                out.append(_finding(f"malware-state:{subject['id']}", "malware-or-supply-chain",
                    "A security subject is in a fail-closed adverse state.",
                    [f"security:{subject['id']}", f"state:{subject['state']}", f"digest:{subject['artifact_digest']}"],
                    severity, prior, artifacts=[subject["id"]], blast_radius="exact-dependency-closure"))
    except (sqlite3.Error, json.JSONDecodeError) as exc:
        out.append(_finding("smith:library-read", "integrity-engine", "Smith could not reconcile the Library projection.",
                            [f"error_type:{type(exc).__name__}"], "high", prior))
    finally: db.close()
    return out, counts


def _boundary_rules(prior: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rows = _read_jsonl(CONFRONTATIONS); grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows[-2000:]: grouped.setdefault(str(row.get("actor") or "unknown"), []).append(row)
    out = []

    def already_investigated(fid: str, snapshot: list[str]) -> bool:
        """Do not reopen a contained identity without new boundary evidence."""
        old = prior.get(fid, {})
        if old.get("state") not in {"contained", "resolved"}:
            return False
        old_evidence = {str(value) for value in old.get("evidence", [])}
        return all(value in old_evidence for value in snapshot)

    for actor, events in grouped.items():
        recent = events[-100:]; count = len(recent)
        unregistered = sum("unregistered" in str(x.get("reason", "")).lower() or "not sovereign" in str(x.get("reason", "")).lower() for x in recent)
        offseat = sum("without a seat" in str(x.get("reason", "")).lower() or "no seat" in str(x.get("reason", "")).lower() for x in recent)
        if count >= 3:
            severity = "high" if count >= 6 and unregistered >= 3 else "medium"
            fid = f"unauthorized-actor:{hashlib.sha256(actor.encode()).hexdigest()[:16]}"
            snapshot = [f"events:{count}", f"last:{recent[-1].get('ts')}"]
            if not already_investigated(fid, snapshot):
                out.append(_finding(fid,
                "unauthorized-access-campaign",
                "A claimed actor identity repeatedly attempted actions outside registered authority; identity is quarantinable but attribution is unproven.",
                [f"actor_claim_sha256:{hashlib.sha256(actor.encode()).hexdigest()}", f"events:{count}",
                 f"unregistered:{unregistered}", f"offseat:{offseat}",
                 f"first:{recent[0].get('ts')}", f"last:{recent[-1].get('ts')}"], severity, prior,
                artifacts=["actor-claim:" + hashlib.sha256(actor.encode()).hexdigest()[:16]],
                blast_radius="identity-and-authority"))
        missing_forensics = sum(not x.get("request_id") and not x.get("source_ip") and not x.get("process_id") for x in recent)
        if count and missing_forensics == count:
            fid = f"forensic-gap:{hashlib.sha256(actor.encode()).hexdigest()[:16]}"
            snapshot = [f"events_without_origin:{missing_forensics}", f"last:{recent[-1].get('ts')}"]
            if not already_investigated(fid, snapshot):
                out.append(_finding(fid,
                "forensic-telemetry-gap", "Unauthorized attempts cannot yet be traced to both network and process ancestry.",
                [f"actor_claim_sha256:{hashlib.sha256(actor.encode()).hexdigest()}",
                 f"events_without_origin:{missing_forensics}", f"first:{recent[0].get('ts')}",
                 f"last:{recent[-1].get('ts')}"],
                "high" if count >= 3 else "medium", prior, blast_radius="incident-investigation"))
    # Smith reads session state but never revokes it; containment remains a governed action.
    session_count = 0
    if CLI_STATE.exists():
        try:
            db = sqlite3.connect(f"file:{CLI_STATE}?mode=ro", uri=True, timeout=5); db.row_factory = sqlite3.Row
            sessions = db.execute("SELECT id,actor_id,role,expires_at,revoked_at FROM sessions").fetchall(); session_count = len(sessions)
            db.close()
        except sqlite3.Error:
            out.append(_finding("smith:session-read", "forensic-telemetry-gap",
                                "Smith could not read the session authority ledger.", ["session-ledger:unreadable"], "high", prior))
    return out, {"confrontations": len(rows), "claimed_actors": len(grouped), "sessions": session_count}


def scan() -> dict[str, Any]:
    CAPTAIN.mkdir(parents=True, exist_ok=True)
    prior = _fold(_read_jsonl(FINDINGS))
    legacy, legacy_counts = _legacy_rules(prior)
    library, library_counts = _library_rules(prior)
    boundary, boundary_counts = _boundary_rules(prior)
    evaluated = legacy + library + boundary
    def material(value: dict[str, Any]) -> str:
        return json.dumps({k: v for k, v in value.items() if k != "ts"}, sort_keys=True, separators=(",", ":"))
    new = [item for item in evaluated if item["id"] not in prior or material(item) != material(prior[item["id"]])]
    with FINDINGS.open("a", encoding="utf-8") as handle:
        for finding in new: handle.write(json.dumps(finding, sort_keys=True) + "\n")
    return {"schema": "arc.smith-scan/v2", "ts": now(), "scanner": "Smith",
            "mode": "inspect-only", "scanned": {**legacy_counts, **library_counts, **boundary_counts},
            "evaluated_findings": len(evaluated), "new_findings": len(new),
            "blocking": sum(x["blocking_status"] == "blocking" for x in evaluated),
            "by_type": {kind: sum(x["violation_type"] == kind for x in evaluated)
                        for kind in sorted({x["violation_type"] for x in evaluated})},
            "authority": {"may_hold": True, "may_request_quarantine": True,
                          "may_request_exact_process_or_session_termination": True,
                          "may_execute_containment_directly": False, "may_promote": False,
                          "may_clear": False, "may_attribute_person": False}}


def status(limit: int = 50) -> dict[str, Any]:
    latest = _fold(_read_jsonl(FINDINGS)); active = [x for x in latest.values() if x.get("state") in {"suspicion", "open"}]
    active.sort(key=lambda x: (x.get("severity") == "critical", x.get("severity") == "high", x.get("ts", "")), reverse=True)
    return {"schema": "arc.smith-status/v2", "ts": now(), "scanner": "Smith", "total": len(latest),
            "active": len(active), "critical": sum(x.get("severity") == "critical" for x in active),
            "high": sum(x.get("severity") == "high" for x in active), "findings": active[:limit],
            "doctrine": "distrust injected data; exact evidence; suspicion is not attribution"}


def investigate_findings(actor: str, signer: Any) -> dict[str, Any]:
    """Governed reconciliation of findings with deterministic contrary evidence.

    This is deliberately separate from ``scan``: Smith cannot call it autonomously.  The ARC
    dispatcher must authorize a Captain/worker actor, and every resolution is appended and signed.
    New contrary evidence reopens the same deterministic finding id on the next scan.
    """
    scan_report = scan()
    prior = _fold(_read_jsonl(FINDINGS))
    confrontations = _read_jsonl(CONFRONTATIONS)
    by_actor: dict[str, list[dict[str, Any]]] = {}
    for row in confrontations:
        by_actor.setdefault(str(row.get("actor") or "unknown"), []).append(row)
    test_source = Path(__file__).resolve().parents[1] / "tests" / "test_cli.py"
    test_digest = _sha_file(test_source)
    test_text = test_source.read_text(encoding="utf-8", errors="replace") if test_source.is_file() else ""
    library_probe = _library_connection()
    library_readable = library_probe is not None
    if library_probe: library_probe.close()
    session_readable = False
    if CLI_STATE.is_file():
        try:
            db = sqlite3.connect(f"file:{CLI_STATE}?mode=ro", uri=True, timeout=5)
            db.execute("SELECT COUNT(*) FROM sessions").fetchone(); db.close(); session_readable = True
        except sqlite3.Error:
            pass
    resolutions: list[dict[str, Any]] = []

    def resolve(item: dict[str, Any], state: str, conclusion: str, evidence: list[str]) -> None:
        body = {**item, "ts": now(), "state": state, "blocking_status": "non_blocking",
                "investigated_by": actor, "investigation_conclusion": conclusion,
                "resolution_evidence": evidence, "historical_finding_preserved": True,
                "reopen_policy": "same deterministic id reopens on fresh contrary evidence"}
        body["resolution_signature"] = signer({k: v for k, v in body.items() if k != "resolution_signature"})
        resolutions.append(body)

    for item in prior.values():
        if item.get("state") not in {"open", "suspicion"}:
            continue
        fid = str(item.get("id", ""))
        if fid.startswith("hallucination-conflict:"):
            evidence = item.get("evidence", [])
            predicate = next((str(x).split(":", 1)[1] for x in evidence if str(x).startswith("predicate:")), "")
            if predicate in SERIES_PREDICATES:
                resolve(item, "resolved", "expected bitemporal series was incorrectly treated as a contradiction",
                        ["detector-rule:SERIES_PREDICATES", "predicate:" + predicate])
        elif fid == "smith:library-read" and library_readable:
            resolve(item, "resolved", "Library projection is currently readable and reconciled",
                    ["library:read-only-open-passed", f"scan_assertions:{scan_report['scanned'].get('assertions', 0)}"])
        elif fid == "smith:session-read" and session_readable:
            resolve(item, "resolved", "session ledger is currently readable",
                    ["session-ledger:read-only-query-passed", f"sessions:{scan_report['scanned'].get('sessions', 0)}"])
        elif fid.startswith("targeting:") and item.get("severity") == "low":
            resolve(item, "resolved", "informational security language is not an imperative targeting instruction",
                    ["classifier:smith-preflight/v3", "directive-context:false"])
        elif fid.startswith("unauthorized-actor:") or fid.startswith("forensic-gap:"):
            actor_hash = fid.split(":", 1)[1]
            claimed = next((name for name in by_actor
                            if hashlib.sha256(name.encode()).hexdigest().startswith(actor_hash)), None)
            if not claimed:
                continue
            events = by_actor[claimed]
            all_denied = all(row.get("event") == "confrontation" and row.get("reason") for row in events)
            synthetic = bool(test_digest and (f'"{claimed}"' in test_text or f"'{claimed}'" in test_text))
            if all_denied:
                conclusion = ("synthetic governance-test identity; every attempt was denied before provider execution"
                              if synthetic else "historical policy-boundary attempts were denied; attribution remains unproven")
                state = "resolved" if synthetic else "contained"
                snapshot = [f"last:{events[-1].get('ts')}"]
                if fid.startswith("unauthorized-actor:"):
                    snapshot.append(f"events:{min(100, len(events))}")
                else:
                    recent = events[-100:]
                    missing = sum(not row.get("request_id") and not row.get("source_ip") and
                                  not row.get("process_id") for row in recent)
                    snapshot.append(f"events_without_origin:{missing}")
                reviewed = {**item, "evidence": list(dict.fromkeys(
                    [str(value) for value in item.get("evidence", [])] + snapshot))}
                resolve(reviewed, state, conclusion,
                        [f"actor_claim_sha256:{hashlib.sha256(claimed.encode()).hexdigest()}",
                         f"denied_events:{len(events)}", f"test_source_sha256:{test_digest or 'unavailable'}",
                         "current-telemetry:pid,parent,executables,transport,source_ip"])
        elif fid.startswith("malware-state:"):
            security_id = fid.split(":", 1)[1]
            db = _library_connection()
            state = None
            if db:
                row = db.execute(
                    "SELECT state,audit_tier,profile FROM security_subjects WHERE id=?", (security_id,)
                ).fetchone()
                if row:
                    state = {"state": row["state"], "tier": row["audit_tier"], "profile": row["profile"]}
                db.close()
            synthetic_revocation_drill = (
                state
                and state["state"] == "revoked"
                and state["profile"] == "synthetic-revocation-drill"
                and security_id.startswith("SEC-drill-")
            )
            if synthetic_revocation_drill:
                resolve(item, "resolved", "synthetic recovery fixture completed its revocation-propagation drill",
                        [f"security:{security_id}", "profile:synthetic-revocation-drill",
                         "state:revoked", "production-subject:false"])
            elif state and state["state"] not in {"suspected", "quarantined", "revoked", "prohibited"}:
                resolve(item, "resolved", "digest-scoped reassessment removed the adverse state",
                        [f"security:{security_id}", f"state:{state['state']}", f"tier:{state['tier']}"])
    if resolutions:
        with FINDINGS.open("a", encoding="utf-8") as handle:
            for item in resolutions:
                handle.write(json.dumps(item, sort_keys=True) + "\n")
    return {"schema": "arc.smith-investigation/v1", "ts": now(), "actor": actor,
            "scan": scan_report, "investigated": len(resolutions),
            "resolved": sum(item["state"] == "resolved" for item in resolutions),
            "contained": sum(item["state"] == "contained" for item in resolutions),
            "resolutions": [{"id": item["id"], "state": item["state"],
                             "conclusion": item["investigation_conclusion"]} for item in resolutions],
            "automatic_clear": False, "attribution_claimed": False}
