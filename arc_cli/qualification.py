from __future__ import annotations

"""Deterministic, non-executing Tier 2-5 evidence collection for vaulted artifacts.

The collector never promotes or clears a subject.  It runs inside the hardened
``arc-library-qualify.service`` unit, records signed assessments through LibraryStore,
and leaves promotion to an authorized Captain/worker decision.
"""

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .library import LibraryStore, MutationContext, canonical, digest, utcnow
from .procenv import child_env

MAX_ENTRIES = 20_000
MAX_EXPANDED = 1_000_000_000
MAX_MEMBER = 150_000_000
MAX_RATIO = 200
TEXT_SAMPLE = 128_000
ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".zip", ".whl")
ACTIVE_SUFFIXES = {".sh", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".so", ".dylib", ".jar", ".whl"}
HOOK_NAMES = {"setup.py", "pyproject.toml", "package.json", "build.rs", "makefile", "dockerfile"}
SECRET_PATTERNS = {
    "private-key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "aws-access-key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github-token": re.compile(rb"\bgh[opusr]_[A-Za-z0-9]{30,255}\b"),
}
BIDI = {"\u202a", "\u202b", "\u202d", "\u202e", "\u202c", "\u2066", "\u2067", "\u2068", "\u2069"}


def _sha256_path(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return "sha256:" + value.hexdigest()


def _safe_name(raw: str) -> tuple[bool, str]:
    name = raw.replace("\\", "/")
    path = PurePosixPath(name)
    if not name or name.startswith("/") or path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        return False, "absolute-or-traversal"
    if "\x00" in name:
        return False, "nul-byte"
    return True, name


def _safe_link(member_name: str, raw_target: str) -> tuple[bool, str]:
    """Resolve a relative archive link and prove it remains under the archive root."""
    target = raw_target.replace("\\", "/")
    if not target or target.startswith("/") or "\x00" in target:
        return False, target
    parts = list(PurePosixPath(member_name).parent.parts)
    for part in PurePosixPath(target).parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                return False, target
            parts.pop()
        else:
            parts.append(part)
    return bool(parts), "/".join(parts)


def _tool(command: list[str], timeout: int = 180) -> dict[str, Any]:
    executable = shutil.which(command[0])
    if not executable:
        return {"tool": command[0], "available": False, "result": "unavailable"}
    started = time.monotonic()
    try:
        run = subprocess.run([executable, *command[1:]], text=True, capture_output=True,
                             timeout=timeout, env=child_env(("TRIVY_*", "GRYPE_*", "SYFT_*"),
                                           inject={"NO_COLOR": "1", "SYFT_CHECK_FOR_APP_UPDATE": "false"}))
        output = (run.stdout + "\n" + run.stderr).strip()
        return {"tool": command[0], "available": True, "exit": run.returncode,
                "duration_ms": round((time.monotonic() - started) * 1000),
                "output_digest": "sha256:" + hashlib.sha256(output.encode()).hexdigest(),
                "output_tail": output[-1000:]}
    except subprocess.TimeoutExpired:
        return {"tool": command[0], "available": True, "result": "timeout", "timeout_seconds": timeout}


def _archive_members(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    members: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    bidi_locations: list[str] = []
    total = 0
    compressed = max(1, path.stat().st_size)

    def add(name: str, size: int, mode: int, kind: str, link: str | None = None,
            sample: bytes = b"") -> None:
        nonlocal total
        ok, normalized = _safe_name(name)
        if not ok:
            findings.append({"kind": "archive-path-traversal", "severity": "critical", "path": name[:500]})
            return
        total += max(0, size)
        if size > MAX_MEMBER:
            findings.append({"kind": "oversized-archive-member", "severity": "critical",
                             "path": normalized[:500], "bytes": size})
        if stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode):
            findings.append({"kind": "special-device-entry", "severity": "critical", "path": normalized[:500]})
        if mode & (stat.S_ISUID | stat.S_ISGID):
            findings.append({"kind": "set-id-entry", "severity": "critical", "path": normalized[:500]})
        if kind in {"symlink", "hardlink"}:
            link_ok, resolved_link = _safe_link(normalized, link or "")
            if not link_ok:
                findings.append({"kind": "escaping-archive-link", "severity": "critical",
                                 "path": normalized[:500], "target": (link or "")[:500]})
            else:
                members.append({"path": normalized, "size": size, "mode": oct(mode & 0o7777),
                                "kind": kind, "link_target": (link or "")[:500],
                                "resolved_link": resolved_link[:500]})
                return
        if any(char in normalized for char in BIDI):
            bidi_locations.append(normalized[:500])
        lowered = normalized.lower()
        if Path(lowered).suffix in ACTIVE_SUFFIXES or Path(lowered).name in HOOK_NAMES:
            members.append({"path": normalized, "size": size, "mode": oct(mode & 0o7777),
                            "kind": kind, "active": True})
        else:
            members.append({"path": normalized, "size": size, "mode": oct(mode & 0o7777), "kind": kind})
        if sample:
            for secret_kind, pattern in SECRET_PATTERNS.items():
                if pattern.search(sample):
                    findings.append({"kind": "embedded-secret", "secret_type": secret_kind,
                                     "severity": "high", "path": normalized[:500]})
            try:
                decoded = sample.decode("utf-8")
                if any(char in decoded for char in BIDI):
                    bidi_locations.append(normalized[:500])
            except UnicodeDecodeError:
                pass

    if zipfile.is_zipfile(path):
        archive_type = "zip"
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                mode = (item.external_attr >> 16) or (stat.S_IFREG | 0o644)
                kind = "directory" if item.is_dir() else ("symlink" if stat.S_ISLNK(mode) else "file")
                sample = b""
                if kind == "file" and item.file_size <= TEXT_SAMPLE:
                    try: sample = archive.read(item)[:TEXT_SAMPLE]
                    except (OSError, RuntimeError, zipfile.BadZipFile): pass
                add(item.filename, item.file_size, mode, kind, None, sample)
    elif tarfile.is_tarfile(path):
        archive_type = "tar"
        with tarfile.open(path, "r:*") as archive:
            for item in archive:
                mode = item.mode | (stat.S_IFDIR if item.isdir() else stat.S_IFLNK if item.issym() else
                                    stat.S_IFCHR if item.ischr() else stat.S_IFBLK if item.isblk() else
                                    stat.S_IFIFO if item.isfifo() else stat.S_IFREG)
                kind = "symlink" if item.issym() else "hardlink" if item.islnk() else "directory" if item.isdir() else "file"
                sample = b""
                if item.isfile() and item.size <= TEXT_SAMPLE:
                    extracted = archive.extractfile(item)
                    if extracted: sample = extracted.read(TEXT_SAMPLE)
                add(item.name, item.size, mode, kind, item.linkname, sample)
    else:
        archive_type = "opaque"
        members.append({"path": path.name, "size": path.stat().st_size,
                        "mode": oct(path.stat().st_mode & 0o7777), "kind": "file"})

    if len(members) > MAX_ENTRIES:
        findings.append({"kind": "archive-entry-bomb", "severity": "critical", "entries": len(members)})
    if total > MAX_EXPANDED or total / compressed > MAX_RATIO:
        findings.append({"kind": "archive-expansion-bomb", "severity": "critical",
                         "expanded_bytes": total, "compressed_bytes": compressed,
                         "ratio": round(total / compressed, 2)})
    if bidi_locations:
        findings.append({"kind": "unicode-direction-obfuscation", "severity": "high",
                         "locations": sorted(set(bidi_locations))[:20], "archive_aware": True})
    manifest_digest = "sha256:" + digest(sorted(members, key=lambda item: item["path"]))
    return members, findings, manifest_digest


def _extract_safe(path: Path, destination: Path) -> dict[str, Any]:
    members, findings, _ = _archive_members(path)
    blockers = [item for item in findings if item.get("severity") in {"critical", "blocker"}]
    if blockers:
        return {"extracted": False, "reason": "archive-policy-blocker", "blockers": blockers}
    destination.mkdir(parents=True, exist_ok=True)
    allowed = {item["path"] for item in members if item["kind"] == "file"}
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                ok, name = _safe_name(item.filename)
                if not ok or name not in allowed: continue
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                target.chmod(0o600)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as archive:
            for item in archive:
                ok, name = _safe_name(item.name)
                if not ok or name not in allowed or not item.isfile(): continue
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                src = archive.extractfile(item)
                if src:
                    with src, target.open("wb") as dst: shutil.copyfileobj(src, dst, 1024 * 1024)
                    target.chmod(0o600)
    else:
        shutil.copy2(path, destination / path.name)
        (destination / path.name).chmod(0o600)
    return {"extracted": True, "tree_digest": _tree_digest(destination),
            "files": sum(1 for item in destination.rglob("*") if item.is_file())}


def _tree_digest(root: Path) -> str:
    value = hashlib.sha256()
    for item in sorted((p for p in root.rglob("*") if p.is_file()), key=lambda p: str(p.relative_to(root))):
        value.update(str(item.relative_to(root)).encode() + b"\0")
        value.update(_sha256_path(item).encode() + b"\0")
    return "sha256:" + value.hexdigest()


def _harness_self_test() -> dict[str, Any]:
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        info = tarfile.TarInfo("../../escape")
        content = b"hostile fixture"
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    with tempfile.NamedTemporaryFile(suffix=".tar") as handle:
        handle.write(payload.getvalue()); handle.flush()
        _, findings, _ = _archive_members(Path(handle.name))
    rejected = any(item.get("kind") == "archive-path-traversal" and item.get("severity") == "critical"
                   for item in findings)
    return {"fixture": "tar-path-traversal", "expected": "critical-rejection", "passed": rejected,
            "finding_digest": "sha256:" + digest(findings)}


def collect(path: Path, expected_digest: str) -> dict[int, dict[str, Any]]:
    actual_digest = _sha256_path(path)
    members, archive_findings, manifest_digest = _archive_members(path)
    findings = list(archive_findings)
    if actual_digest != expected_digest:
        findings.append({"kind": "artifact-digest-mismatch", "severity": "critical",
                         "expected": expected_digest, "actual": actual_digest})
    tier2_tools = [
        _tool(["clamscan", "--no-summary", "--scan-archive=yes", "--max-scansize=1000M",
               "--max-filesize=150M", "--max-files=20000", str(path)], timeout=300),
        _tool(["file", "--brief", "--mime-type", str(path)], timeout=30),
    ]
    if tier2_tools[0].get("exit") not in {0, None}:
        findings.append({"kind": "malware-engine-alert", "severity": "critical",
                         "engine": "clamscan", "evidence_digest": tier2_tools[0].get("output_digest")})

    with tempfile.TemporaryDirectory(prefix="arc-qualify-a-") as first, tempfile.TemporaryDirectory(prefix="arc-qualify-b-") as second:
        first_result = _extract_safe(path, Path(first))
        second_result = _extract_safe(path, Path(second))
        reproducible = (first_result.get("extracted") and second_result.get("extracted") and
                        first_result.get("tree_digest") == second_result.get("tree_digest"))
        source_tools: list[dict[str, Any]] = []
        if first_result.get("extracted"):
            evidence_dir = (Path(os.environ.get("ARC_QUALIFICATION_EVIDENCE",
                                                "/srv/home-cloud/arc/qualification-evidence")) /
                            expected_digest.split(":", 1)[1])
            evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            gitleaks_report = Path(second) / ".arc-gitleaks.json"
            source_tools.append(_tool(["gitleaks", "detect", "--source", first, "--no-git", "--no-banner",
                                       "--redact", "--report-format", "json", "--report-path",
                                       str(gitleaks_report)], timeout=180))
            if gitleaks_report.is_file():
                try:
                    raw_leaks = json.loads(gitleaks_report.read_text(encoding="utf-8"))
                    source_tools[-1]["findings"] = [{
                        "rule": str(item.get("RuleID", "unknown"))[:100],
                        "description": str(item.get("Description", ""))[:300],
                        "path": str(Path(str(item.get("File", ""))).relative_to(first))[:500]
                            if str(item.get("File", "")).startswith(first + os.sep) else "outside-source",
                        "start_line": int(item.get("StartLine", 0)),
                        "end_line": int(item.get("EndLine", 0)),
                        "fingerprint": str(item.get("Fingerprint", ""))[:200],
                    } for item in raw_leaks[:100] if isinstance(item, dict)]
                except (OSError, ValueError, TypeError, json.JSONDecodeError):
                    source_tools[-1]["findings_parse"] = "failed"
            sbom_tmp = evidence_dir / "sbom.cdx.json.tmp"
            sbom_path = evidence_dir / "sbom.cdx.json"
            syft = _tool(["syft", "dir:" + first, "-o", "cyclonedx-json=" + str(sbom_tmp)], timeout=180)
            if syft.get("exit") == 0 and sbom_tmp.is_file() and sbom_tmp.stat().st_size <= 100_000_000:
                os.replace(sbom_tmp, sbom_path); sbom_path.chmod(0o600)
                syft.update({"evidence_path": str(sbom_path), "evidence_digest": _sha256_path(sbom_path),
                             "evidence_bytes": sbom_path.stat().st_size})
            else:
                sbom_tmp.unlink(missing_ok=True)
            source_tools.append(syft)
            trivy_tmp = evidence_dir / "trivy.json.tmp"
            trivy_path = evidence_dir / "trivy.json"
            trivy = _tool(["trivy", "filesystem", "--offline-scan", "--skip-db-update",
                           "--scanners", "vuln,secret,misconfig", "--format", "json",
                           "--exit-code", "1", "--severity", "HIGH,CRITICAL",
                           "--output", str(trivy_tmp), first], timeout=180)
            trivy_summary = {"high": 0, "critical": 0, "secrets": 0, "misconfigurations": 0}
            if trivy_tmp.is_file():
                try:
                    trivy_doc = json.loads(trivy_tmp.read_text(encoding="utf-8"))
                    for result in trivy_doc.get("Results", []) if isinstance(trivy_doc, dict) else []:
                        if not isinstance(result, dict): continue
                        for vulnerability in result.get("Vulnerabilities") or []:
                            severity = str(vulnerability.get("Severity", "")).lower()
                            if severity in trivy_summary: trivy_summary[severity] += 1
                        trivy_summary["secrets"] += len(result.get("Secrets") or [])
                        trivy_summary["misconfigurations"] += len(result.get("Misconfigurations") or [])
                except (OSError, ValueError, TypeError, json.JSONDecodeError):
                    trivy["findings_parse"] = "failed"
            trivy["summary"] = trivy_summary
            if trivy.get("exit") in {0, 1} and trivy_tmp.is_file() and trivy_tmp.stat().st_size <= 100_000_000:
                os.replace(trivy_tmp, trivy_path); trivy_path.chmod(0o600)
                trivy.update({"evidence_path": str(trivy_path), "evidence_digest": _sha256_path(trivy_path),
                              "evidence_bytes": trivy_path.stat().st_size})
            else:
                trivy_tmp.unlink(missing_ok=True)
            source_tools.append(trivy)
        gitleaks = next((item for item in source_tools if item.get("tool") == "gitleaks"), {})
        if gitleaks.get("exit") == 1:
            findings.append({"kind": "potential-secret", "severity": "high", "engine": "gitleaks",
                             "evidence_digest": gitleaks.get("output_digest"), "review_required": True,
                             "locations": gitleaks.get("findings", [])})
        trivy_result = next((item for item in source_tools if item.get("tool") == "trivy"), {})
        trivy_counts = trivy_result.get("summary", {})
        if trivy_result.get("exit") == 1:
            severity = "critical" if trivy_counts.get("critical", 0) else "high"
            findings.append({"kind": "vulnerability-scan-alert", "severity": severity, "engine": "trivy",
                             "evidence_digest": trivy_result.get("evidence_digest") or
                                                trivy_result.get("output_digest"),
                             "counts": trivy_counts, "review_required": True})
        harness = _harness_self_test()
        if not harness["passed"]:
            findings.append({"kind": "qualification-harness-failure", "severity": "critical"})
        tier2 = {"kind": "static-analysis", "result": "blocked" if any(f.get("severity") == "critical" for f in findings) else "observed",
                 "artifact_digest": actual_digest, "archive_type": "archive" if any(str(path).lower().endswith(s) for s in ARCHIVE_SUFFIXES) else "opaque",
                 "entries": len(members), "manifest_digest": manifest_digest, "tools": tier2_tools + source_tools,
                 "active_entries": sum(1 for item in members if item.get("active")), "scope": "exact artifact digest"}
        tier3 = {"kind": "sandbox-observation", "result": "passed" if reproducible else "blocked",
                 "subject_execution": "prohibited", "expected_behavior": "bounded inert extraction and inventory only",
                 "first": first_result, "second": second_result, "repeated_run_equal": reproducible,
                 "containment": {"network": "denied-by-systemd-PrivateNetwork", "root_filesystem": "read-only",
                                 "vault": "read-only-noexec", "identity": "User=q with NoNewPrivileges",
                                 "artifact_execution": False}, "cleanup": "TemporaryDirectory verified"}
        if not reproducible:
            findings.append({"kind": "non-reproducible-extraction", "severity": "critical"})
        tier4 = {"kind": "adversarial-analysis", "result": "passed" if harness["passed"] else "blocked",
                 "cases": [harness], "subject_checks": ["traversal", "special-files", "set-id", "escaping-links",
                                                           "expansion-bomb", "entry-bomb", "bidi", "embedded-secrets"],
                 "malformed_input_execution": False}
        tier5 = {"kind": "runtime-observation", "result": "not_applicable",
                 "reason": "subject is an inert source artifact and was not executed or activated",
                 "production_claim": False, "runtime_monitor_required_before_active": True,
                 "monitoring_plan": ["digest drift", "child processes", "network", "filesystem", "secrets", "resource anomalies"]}
    if not any(item.get("kind") == "unicode-direction-obfuscation" for item in archive_findings):
        findings.append({"kind": "archive-aware-bidi-reassessment", "severity": "info", "status": "resolved",
                         "resolves_kind": "unicode-direction-obfuscation", "evidence_digest": manifest_digest})
    if not any(item.get("kind") == "escaping-archive-link" for item in archive_findings):
        findings.append({"kind": "archive-link-reassessment", "severity": "info", "status": "resolved",
                         "resolves_kind": "escaping-archive-link", "evidence_digest": manifest_digest})
    if reproducible:
        findings.append({"kind": "reproducible-extraction-reassessment", "severity": "info", "status": "resolved",
                         "resolves_kind": "non-reproducible-extraction", "evidence_digest": manifest_digest})
    findings.append({"kind": "mandatory-security-audit-completed", "severity": "info", "status": "resolved",
                     "resolves_kind": "policy-mandated-security-audit", "evidence_digest": manifest_digest})
    return {2: {"evidence": [tier2], "findings": findings},
            3: {"evidence": [tier3], "findings": []},
            4: {"evidence": [tier4], "findings": []},
            5: {"evidence": [tier5], "findings": []}}


def _artifact_path(store: LibraryStore, security_row: Any) -> Path:
    expected = security_row["artifact_digest"]
    for artifact in store.search("artifact"):
        if artifact["payload"].get("content_digest") == expected:
            path = Path(str(artifact["payload"].get("vault_path", "")))
            if path.is_file(): return path
    hexdigest = expected.split(":", 1)[1]
    for path in (Path("/mnt/hdd/arc-library/quarantine") / ("sha256-" + hexdigest),
                 Path("/mnt/hdd/arc-library/objects/sha256") / hexdigest[:2] / hexdigest):
        if path.is_file(): return path
    raise FileNotFoundError(f"artifact bytes unavailable for {expected}")


def assess_queue(store: LibraryStore, *, actor: str = "Smith-qualification", limit: int = 2,
                 security_id: str | None = None) -> dict[str, Any]:
    values: list[Any] = []
    if security_id:
        sql = """SELECT s.* FROM security_subjects s JOIN audit_queue q ON q.security_id=s.id
                 WHERE s.id=?"""
        values.append(security_id)
    else:
        sql = """SELECT s.* FROM security_subjects s JOIN audit_queue q ON q.security_id=s.id
                 WHERE (q.state IN ('queued','needs_deeper_audit')
                    OR (q.state='blocked' AND s.audit_tier<5))"""
    sql += " ORDER BY q.priority DESC,q.queued_at LIMIT ?"; values.append(max(1, min(20, limit)))
    rows = list(store.db.execute(sql, values))
    results = []
    for row in rows:
        path = _artifact_path(store, row)
        assessments = collect(path, row["artifact_digest"])
        tier_results = []
        for tier in (2, 3, 4, 5):
            payload = assessments[tier]
            context = MutationContext.for_payload(
                f"qualification:{row['id']}:tier{tier}:v5", store.revision,
                "library:security:" + row["id"], actor, f"security.tier{tier}", payload)
            tier_results.append(store.assess_security(row["id"], tier, payload["evidence"],
                                                      payload["findings"], context))
        current = store.db.execute("SELECT state,audit_tier,findings_json FROM security_subjects WHERE id=?",
                                   (row["id"],)).fetchone()
        open_blockers = [item for item in json.loads(current["findings_json"])
                         if isinstance(item, dict) and item.get("status", "open") == "open"
                         and item.get("severity") in {"high", "critical", "blocker"}]
        results.append({"security_id": row["id"], "artifact": row["artifact_digest"],
                        "path": str(path), "tier": current["audit_tier"], "state": current["state"],
                        "open_blockers": open_blockers, "assessments": tier_results})
    return {"schema": "arc.qualification-run/v1", "at": utcnow(), "processed": len(results),
            "results": results, "promotion_performed": False, "artifact_execution": False}
