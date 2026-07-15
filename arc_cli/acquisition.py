from __future__ import annotations

"""Bounded, fail-closed acquisition for ARC Library v3.

Payloads are written into quarantine first.  A clean, non-executable object is moved
atomically into the SHA-256 vault; executable content remains inert in quarantine and
is entered into the security audit queue.  Source statements and retrieval outcomes
are assertions, not truth.
"""

import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .library import (
    EPISTEMIC_STATES, SCHEMA, STORAGE_BUDGET, TOTAL_STORAGE_BUDGET,
    LibraryStore, MutationContext, canonical, digest, utcnow,
)

SOURCE_ID = re.compile(r"SRC-[A-Za-z0-9._:-]+$")
JOB_ID = re.compile(r"ACQ-[A-Za-z0-9._:-]+$")
SHA256 = re.compile(r"(?:sha256:)?([0-9a-f]{64})$")
EXECUTABLE_SUFFIXES = {
    ".apk", ".appimage", ".bat", ".bin", ".cmd", ".deb", ".dll", ".dmg",
    ".exe", ".jar", ".msi", ".pkg", ".ps1", ".rpm", ".sh", ".so", ".whl",
}
EXECUTABLE_TYPES = {
    "application/java-archive", "application/vnd.android.package-archive",
    "application/vnd.microsoft.portable-executable", "application/x-executable",
    "application/x-sharedlib", "application/x-shellscript",
}


def _vault_root() -> Path:
    return Path(os.environ.get("ARC_LIBRARY_VAULT", "/mnt/hdd/arc-library"))


def _public_host(host: str) -> list[str]:
    try:
        rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"source host cannot be resolved: {host}") from exc
    addresses = sorted({row[4][0] for row in rows})
    if not addresses:
        raise ValueError(f"source host has no addresses: {host}")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise PermissionError(f"source resolves to a non-public address: {address}")
    return addresses


def _host_allowed(host: str, allowed: list[str]) -> bool:
    normalized = host.rstrip(".").lower()
    return any(normalized == str(item).rstrip(".").lower() for item in allowed)


def validate_url(url: str, allowed_hosts: list[str], *, resolve: bool = True) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and os.environ.get("ARC_LIBRARY_ALLOW_HTTP_FOR_TESTS") == "1"
    ):
        raise PermissionError("acquisition requires HTTPS")
    if parsed.username or parsed.password or not parsed.hostname or parsed.fragment:
        raise ValueError("source URL may not contain credentials or fragments")
    if parsed.port not in {None, 80, 443}:
        raise PermissionError("source URL uses a disallowed port")
    if not _host_allowed(parsed.hostname, allowed_hosts):
        raise PermissionError(f"source host is not allowlisted: {parsed.hostname}")
    addresses = _public_host(parsed.hostname) if resolve else []
    return {"scheme": parsed.scheme, "host": parsed.hostname, "addresses": addresses}


class _Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts: list[str]):
        super().__init__(); self.hosts = hosts

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> Any:
        validate_url(newurl, self.hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_executable(path: Path, media_type: str | None, head: bytes) -> bool:
    if path.suffix.lower() in EXECUTABLE_SUFFIXES or (media_type or "").split(";", 1)[0] in EXECUTABLE_TYPES:
        return True
    return head.startswith((b"\x7fELF", b"MZ", b"#!"))


class AcquisitionManager:
    def __init__(self, store: LibraryStore, vault: Path | None = None):
        self.store = store
        self.vault = vault or _vault_root()
        self.objects = self.vault / "objects" / "sha256"
        self.quarantine = self.vault / "quarantine"

    def _source(self, source_id: str) -> dict[str, Any]:
        row = self.store.db.execute("SELECT * FROM acquisition_sources WHERE id=?", (source_id,)).fetchone()
        if not row: raise ValueError(f"unknown acquisition source: {source_id}")
        item = dict(row); item["payload"] = json.loads(item.pop("payload_json")); return item

    def register_source(self, source_id: str, payload: dict[str, Any],
                        context: MutationContext) -> dict[str, Any]:
        if not SOURCE_ID.fullmatch(source_id): raise ValueError("source id must use SRC- prefix")
        required = {"name", "source_type", "authority", "allowed_hosts", "license", "category"}
        missing = required - payload.keys()
        if missing: raise ValueError("source is missing: " + ", ".join(sorted(missing)))
        if payload["category"] not in STORAGE_BUDGET: raise ValueError("unknown storage category")
        hosts = payload["allowed_hosts"]
        if not isinstance(hosts, list) or not hosts or len(hosts) > 20:
            raise ValueError("source requires 1-20 exact allowed_hosts")
        if any(not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", str(x)) for x in hosts):
            raise ValueError("source contains an invalid hostname")
        max_object = int(payload.get("max_object_bytes", min(STORAGE_BUDGET[payload["category"]], 10_000_000_000)))
        if not 1 <= max_object <= STORAGE_BUDGET[payload["category"]]:
            raise ValueError("source max_object_bytes is outside its category budget")
        normalized = {**payload, "allowed_hosts": sorted({str(x).lower() for x in hosts}),
                      "max_object_bytes": max_object, "restricted": bool(payload.get("restricted", False))}
        for key in ("manifest_url",):
            if normalized.get(key): validate_url(normalized[key], normalized["allowed_hosts"], resolve=False)
        def apply(db: Any, rev: int) -> Any:
            at = utcnow(); old = db.execute("SELECT created_at FROM acquisition_sources WHERE id=?", (source_id,)).fetchone()
            db.execute("INSERT OR REPLACE INTO acquisition_sources VALUES(?,?,?,?,?,?,?)",
                       (source_id, canonical(normalized), 1, None, old[0] if old else at, at, rev))
            return {"source_id": source_id, "enabled": True, "policy": normalized,
                    "external_claims_trusted": False}
        return self.store.mutate("acquisition.source.register", context, apply)

    def sources(self) -> dict[str, Any]:
        rows = []
        for row in self.store.db.execute("SELECT * FROM acquisition_sources ORDER BY id"):
            item = dict(row); item["payload"] = json.loads(item.pop("payload_json")); rows.append(item)
        return {"sources": rows, "count": len(rows)}

    def enqueue(self, job_id: str, source_id: str, payload: dict[str, Any],
                context: MutationContext) -> dict[str, Any]:
        if not JOB_ID.fullmatch(job_id): raise ValueError("job id must use ACQ- prefix")
        source = self._source(source_id); policy = source["payload"]
        if not source["enabled"]: raise PermissionError("acquisition source is disabled")
        if policy.get("restricted"): raise PermissionError("restricted sources are metadata-only")
        url = str(payload.get("url", "")); validation = validate_url(url, policy["allowed_hosts"], resolve=False)
        category = str(payload.get("category", policy["category"]))
        if category not in STORAGE_BUDGET: raise ValueError("unknown storage category")
        if category != policy["category"]: raise PermissionError("job category differs from source policy")
        max_bytes = int(payload.get("max_bytes", policy["max_object_bytes"]))
        if not 1 <= max_bytes <= min(int(policy["max_object_bytes"]), STORAGE_BUDGET[category]):
            raise ValueError("job max_bytes exceeds source or category policy")
        expected = payload.get("expected_digest")
        if expected and not SHA256.fullmatch(str(expected)): raise ValueError("expected_digest must be SHA-256")
        license_name = str(payload.get("license", policy["license"])).strip()
        if not license_name: raise ValueError("a license assertion is required")
        def apply(db: Any, rev: int) -> Any:
            at = utcnow()
            duplicate = db.execute("""SELECT id FROM acquisition_jobs WHERE source_id=? AND url=?
              AND COALESCE(expected_digest,'')=COALESCE(?, '')""", (source_id, url, str(expected) if expected else None)).fetchone()
            if duplicate: raise ValueError(f"object is already queued as {duplicate[0]}")
            db.execute("""INSERT INTO acquisition_jobs(id,source_id,url,expected_digest,category,max_bytes,
              media_type,license,state,attempts,not_before,created_at,updated_at,revision)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (job_id, source_id, url, str(expected) if expected else None, category, max_bytes,
               payload.get("media_type"), license_name, "queued", 0, payload.get("not_before"), at, at, rev))
            return {"job_id": job_id, "state": "queued", "url": url, "source": source_id,
                    "host": validation["host"], "automatic": bool(payload.get("automatic", True))}
        return self.store.mutate("acquisition.enqueue", context, apply)

    def status(self) -> dict[str, Any]:
        counts = {r["state"]: r["n"] for r in self.store.db.execute(
            "SELECT state,COUNT(*) n FROM acquisition_jobs GROUP BY state")}
        recent = [dict(r) for r in self.store.db.execute(
            "SELECT id,source_id,url,state,attempts,artifact_id,content_digest,bytes,disposition,error,updated_at "
            "FROM acquisition_jobs ORDER BY updated_at DESC LIMIT 30")]
        mount = None
        try:
            mount = next((line for line in Path("/proc/mounts").read_text().splitlines()
                          if line.split()[1] == str(self.quarantine)), None)
        except OSError: pass
        mount_options = mount.split()[3].split(",") if mount else []
        return {"counts": counts, "recent": recent, "sources": self.sources()["count"],
                "vault": str(self.vault), "automatic_allowed": self.store.storage_status()["automatic_acquisition_allowed"],
                "quarantine_mount": {"separate": bool(mount), "noexec": "noexec" in mount_options,
                                     "nosuid": "nosuid" in mount_options, "nodev": "nodev" in mount_options}}

    def _claim(self, context: MutationContext) -> dict[str, Any]:
        def apply(db: Any, rev: int) -> Any:
            row = db.execute("""SELECT * FROM acquisition_jobs WHERE state IN ('queued','retry')
              AND (not_before IS NULL OR not_before<=?) ORDER BY created_at,id LIMIT 1""", (utcnow(),)).fetchone()
            if not row: return {"claimed": False}
            db.execute("UPDATE acquisition_jobs SET state='downloading',attempts=attempts+1,updated_at=?,revision=? WHERE id=?",
                       (utcnow(), rev, row["id"]))
            return {"claimed": True, "job": dict(row)}
        return self.store.mutate("acquisition.claim", context, apply)

    def _download(self, job: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
        policy = source["payload"]
        network = validate_url(job["url"], policy["allowed_hosts"])
        self.quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.objects.mkdir(parents=True, exist_ok=True, mode=0o750)
        part = self.quarantine / (job["id"] + ".part-" + uuid.uuid4().hex)
        opener = urllib.request.build_opener(_Redirects(policy["allowed_hosts"]),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        request = urllib.request.Request(job["url"], headers={"User-Agent": "ARC-Library/0.5 (+governed acquisition)"})
        total = 0; sha = hashlib.sha256(); head = b""; final_url = job["url"]; media = job.get("media_type")
        try:
            with opener.open(request, timeout=60) as response:
                final_url = response.geturl(); validate_url(final_url, policy["allowed_hosts"])
                length = response.headers.get("Content-Length")
                if length and int(length) > int(job["max_bytes"]): raise ValueError("Content-Length exceeds job limit")
                media = media or response.headers.get_content_type()
                fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    while True:
                        chunk = response.read(min(1024 * 1024, int(job["max_bytes"]) - total + 1))
                        if not chunk: break
                        total += len(chunk)
                        if total > int(job["max_bytes"]): raise ValueError("download exceeds job limit")
                        if len(head) < 512: head += chunk[:512-len(head)]
                        sha.update(chunk); handle.write(chunk)
                    handle.flush(); os.fsync(handle.fileno())
            value = sha.hexdigest(); expected = job.get("expected_digest")
            if expected and value != SHA256.fullmatch(expected).group(1): raise ValueError("download digest does not match expected digest")
            scanner = os.environ.get("ARC_LIBRARY_SCANNER", shutil.which("clamscan") or "")
            if not scanner: raise RuntimeError("malware scanner unavailable; object remains quarantined")
            scan = subprocess.run([scanner, "--no-summary", str(part)], text=True, capture_output=True, timeout=600)
            scan_evidence = {"engine": Path(scanner).name, "exit": scan.returncode,
                             "output_digest": "sha256:" + hashlib.sha256((scan.stdout + scan.stderr).encode()).hexdigest()}
            if scan.returncode == 1: raise PermissionError("malware scanner reported an infected object")
            if scan.returncode != 0: raise RuntimeError(f"malware scanner failed with exit {scan.returncode}")
            executable = _is_executable(Path(urllib.parse.urlsplit(final_url).path), media, head)
            if executable:
                target = self.quarantine / ("sha256-" + value)
                disposition = "audit_staged"
            else:
                target = self.objects / value[:2] / value[2:4] / value
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
                disposition = "vaulted"
            if target.exists(): part.unlink()
            else: os.replace(part, target)
            return {"ok": True, "digest": "sha256:" + value, "bytes": total,
                    "path": str(target), "media_type": media or mimetypes.guess_type(final_url)[0],
                    "executable": executable, "disposition": disposition, "network": network,
                    "final_url": final_url, "scan": scan_evidence}
        except Exception:
            # Deliberately retain a bounded partial or suspect object in quarantine for evidence.
            if part.exists():
                failed = self.quarantine / (job["id"] + ".blocked-" + uuid.uuid4().hex[:8])
                os.replace(part, failed)
            raise

    def _finalize(self, job: dict[str, Any], outcome: dict[str, Any], root: MutationContext) -> dict[str, Any]:
        key = root.idempotency_key + ":finalize:" + job["id"]
        context = MutationContext.for_payload(key, self.store.revision, "acquisition:" + job["id"],
                                              root.actor, "acquisition.finalize", outcome)
        def apply(db: Any, rev: int) -> Any:
            now = utcnow(); value = outcome["digest"].split(":", 1)[1]
            artifact_id = "ART-" + value
            payload = {"content_digest": outcome["digest"], "bytes": outcome["bytes"],
                       "storage_category": job["category"], "media_type": outcome.get("media_type"),
                       "vault_path": outcome["path"], "disposition": outcome["disposition"],
                       "source_job": job["id"], "license_assertion": job["license"]}
            old = db.execute("SELECT id FROM entities WHERE id=?", (artifact_id,)).fetchone()
            if not old:
                db.execute("INSERT INTO entities VALUES(?,?,?,?,?,?,?,?)",
                           (artifact_id, "artifact", SCHEMA, canonical(payload),
                            "quarantined" if outcome["executable"] else "active", rev, now, now))
            source = self._source(job["source_id"])["payload"]
            assertion_id = "ASR-acq-" + uuid.uuid4().hex
            document = {"subject_id": artifact_id, "predicate": "retrieved_content",
                        "value": {"digest": outcome["digest"], "bytes": outcome["bytes"], "url": job["url"]},
                        "source_id": job["source_id"], "source_type": source["source_type"],
                        "acquisition_method": "bounded HTTPS into quarantine", "evidence": [outcome["scan"]],
                        "valid_from": now, "valid_to": None}
            sig = self.store._signature(document)
            db.execute("INSERT INTO assertions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (assertion_id, artifact_id, "retrieved_content", canonical(document["value"]), "claim",
               job["source_id"], source["source_type"], document["acquisition_method"], job["id"], root.actor,
               source.get("authority"), now, None, now, canonical(document["evidence"]), "sha256:" + digest(document),
               .8, "release", source.get("jurisdiction"), canonical({"license": job["license"]}), None,
               "refresh before consequential use", "unknown", None, None, SCHEMA, sig, rev))
            security_id = None
            if outcome["executable"]:
                security_id = "SEC-" + value
                if not db.execute("SELECT 1 FROM security_subjects WHERE id=?", (security_id,)).fetchone():
                    db.execute("INSERT INTO security_subjects VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (security_id, outcome["digest"], None, None, "sha256:" + digest([]), None, None, None,
                       None, "minimal", "awaiting_audit", 1, "[]", canonical([outcome["scan"]]), now, rev))
                    db.execute("INSERT INTO audit_queue VALUES(?,?,?,?,?,?)",
                               (security_id, "new executable acquisition", 60, "queued", now, rev))
            receipt_id = "ACQR-" + uuid.uuid4().hex
            receipt = {"job_id": job["id"], "artifact_id": artifact_id, "assertion_id": assertion_id,
                       "security_id": security_id, **outcome}
            db.execute("INSERT INTO acquisition_receipts VALUES(?,?,?,?,?,?)",
                       (receipt_id, job["id"], "complete", canonical(receipt), now, rev))
            db.execute("""UPDATE acquisition_jobs SET state='complete',artifact_id=?,content_digest=?,bytes=?,
              disposition=?,error=NULL,updated_at=?,revision=? WHERE id=?""",
              (artifact_id, outcome["digest"], outcome["bytes"], outcome["disposition"], now, rev, job["id"]))
            return {"receipt_id": receipt_id, **receipt}
        return self.store.mutate("acquisition.finalize", context, apply)

    def _fail(self, job: dict[str, Any], error: Exception, root: MutationContext) -> dict[str, Any]:
        message = f"{type(error).__name__}: {error}"[:1000]
        context = MutationContext.for_payload(root.idempotency_key + ":fail:" + job["id"], self.store.revision,
                                              "acquisition:" + job["id"], root.actor,
                                              "acquisition.fail", {"error": message})
        def apply(db: Any, rev: int) -> Any:
            now = utcnow(); receipt_id = "ACQR-" + uuid.uuid4().hex
            receipt = {"job_id": job["id"], "state": "blocked", "error": message,
                       "retained_in_quarantine": True}
            db.execute("INSERT INTO acquisition_receipts VALUES(?,?,?,?,?,?)",
                       (receipt_id, job["id"], "blocked", canonical(receipt), now, rev))
            db.execute("UPDATE acquisition_jobs SET state='blocked',error=?,updated_at=?,revision=? WHERE id=?",
                       (message, now, rev, job["id"]))
            return {"receipt_id": receipt_id, **receipt}
        return self.store.mutate("acquisition.fail", context, apply)

    def run_one(self, context: MutationContext) -> dict[str, Any]:
        storage = self.store.storage_status()
        if not storage["automatic_acquisition_allowed"]:
            raise PermissionError("automatic acquisition is stopped at 90% storage utilization")
        claim = self._claim(context)
        if not claim["data"]["claimed"]: return {"state": "idle", "claimed": False, "revision": claim["revision"]}
        job = claim["data"]["job"]
        source = self._source(job["source_id"])
        category = storage["categories"][job["category"]]
        if category["used"] + int(job["max_bytes"]) > category["budget"]:
            return self._fail(job, PermissionError("category budget would be exceeded"), context)
        try:
            return self._finalize(job, self._download(job, source), context)
        except Exception as exc:
            return self._fail(job, exc, context)
