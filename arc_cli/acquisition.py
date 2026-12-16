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
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .library import (
    EPISTEMIC_STATES, SCHEMA, STORAGE_BUDGET, TOTAL_STORAGE_BUDGET,
    LibraryStore, MutationContext, canonical, digest, utcnow,
)
from .procenv import child_env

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

DEFAULT_CATALOGS: dict[str, dict[str, Any]] = {
    "SRC-pypi-updates": {
        "name": "PyPI latest package releases", "source_type": "package-registry",
        "authority": "Python Packaging Authority", "allowed_hosts": ["pypi.org"],
        "license": "mixed-upstream; metadata-only", "category": "packages", "restricted": True,
        "feed_url": "https://pypi.org/rss/updates.xml", "feed_format": "rss",
        "max_items_per_poll": 100, "max_feed_bytes": 2_000_000, "max_object_bytes": 5_000_000,
        "poll_interval_seconds": 1800,
    },
    "SRC-huggingface-models": {
        "name": "Hugging Face recently modified models", "source_type": "model-registry",
        "authority": "Hugging Face Hub", "allowed_hosts": ["huggingface.co"],
        "license": "mixed-upstream; metadata-only", "category": "knowledge", "restricted": True,
        "feed_url": "https://huggingface.co/api/models?sort=lastModified&direction=-1&limit=100",
        "feed_format": "json-list", "json_kind": "huggingface-models", "max_items_per_poll": 100,
        "max_feed_bytes": 3_000_000, "max_object_bytes": 5_000_000, "poll_interval_seconds": 3600,
    },
    "SRC-huggingface-datasets": {
        "name": "Hugging Face recently modified datasets", "source_type": "dataset-registry",
        "authority": "Hugging Face Hub", "allowed_hosts": ["huggingface.co"],
        "license": "mixed-upstream; metadata-only", "category": "knowledge", "restricted": True,
        "feed_url": "https://huggingface.co/api/datasets?sort=lastModified&direction=-1&limit=100",
        "feed_format": "json-list", "json_kind": "huggingface-datasets", "max_items_per_poll": 100,
        "max_feed_bytes": 3_000_000, "max_object_bytes": 5_000_000, "poll_interval_seconds": 3600,
    },
    "SRC-github-uv-releases": {
        "name": "uv signed release source snapshots", "source_type": "source-repository",
        "authority": "astral-sh/uv maintainers", "allowed_hosts": ["github.com", "codeload.github.com"],
        "license": "Apache-2.0 OR MIT", "category": "source", "restricted": False,
        "feed_url": "https://github.com/astral-sh/uv/releases.atom", "feed_format": "github-release-atom",
        "github_repository": "astral-sh/uv", "max_items_per_poll": 10, "max_feed_bytes": 1_000_000,
        "max_object_bytes": 150_000_000, "item_media_type": "application/gzip",
        "force_security_audit": True, "poll_interval_seconds": 3600,
    },
    "SRC-nvd-modified": {
        "name": "NVD modified CVE feed", "source_type": "security-advisory",
        "authority": "NIST National Vulnerability Database", "allowed_hosts": ["nvd.nist.gov"],
        "license": "U.S. Government work", "category": "knowledge", "restricted": False,
        "feed_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz",
        "feed_format": "direct-object", "feed_media_type": "application/gzip",
        "item_media_type": "application/gzip", "max_items_per_poll": 1, "max_feed_bytes": 50_000_000,
        "max_object_bytes": 50_000_000, "poll_interval_seconds": 3600,
    },
    "SRC-cisa-kev": {
        "name": "CISA Known Exploited Vulnerabilities catalog", "source_type": "security-advisory",
        "authority": "U.S. Cybersecurity and Infrastructure Security Agency", "allowed_hosts": ["www.cisa.gov"],
        "license": "U.S. Government work", "category": "knowledge", "restricted": False,
        "feed_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "feed_format": "direct-object", "feed_media_type": "application/json",
        "item_media_type": "application/json", "max_items_per_poll": 1, "max_feed_bytes": 20_000_000,
        "max_object_bytes": 20_000_000, "poll_interval_seconds": 3600,
    },
    "SRC-python-docs": {
        "name": "Python 3.14 text documentation", "source_type": "official-documentation",
        "authority": "Python Software Foundation", "allowed_hosts": ["docs.python.org"],
        "license": "PSF-2.0", "category": "knowledge", "restricted": False,
        "feed_url": "https://docs.python.org/3/archives/python-3.14-docs-text.zip",
        "feed_format": "direct-object", "feed_media_type": "application/zip",
        "item_media_type": "application/zip", "max_items_per_poll": 1, "max_feed_bytes": 100_000_000,
        "max_object_bytes": 100_000_000, "force_security_audit": True,
        "poll_interval_seconds": 86400,
    },
    "SRC-datagov": {
        "name": "Data.gov recently modified datasets", "source_type": "dataset-registry",
        "authority": "U.S. General Services Administration", "allowed_hosts": ["api.gsa.gov"],
        "license": "mixed-upstream; metadata-only", "category": "knowledge", "restricted": True,
        "acquisition_mode": "metadata_only", "reference_url": "https://api.gsa.gov/technology/datagov/v4/",
        "credential_policy": "X-Api-Key required; DEMO_KEY prohibited for unattended production polling",
        "state": "credential_required", "max_object_bytes": 5_000_000, "poll_interval_seconds": 21600,
    },
    "SRC-iana-protocols": {
        "name": "IANA protocol numbers registry", "source_type": "standards-authority",
        "authority": "Internet Assigned Numbers Authority", "allowed_hosts": ["www.iana.org"],
        "license": "IANA registry data; ICANN terms", "category": "knowledge", "restricted": False,
        "feed_url": "https://www.iana.org/assignments/protocol-numbers/protocol-numbers-1.csv",
        "feed_format": "direct-object", "feed_media_type": "text/csv", "item_media_type": "text/csv",
        "max_items_per_poll": 1, "max_feed_bytes": 5_000_000, "max_object_bytes": 5_000_000,
        "poll_interval_seconds": 86400,
    },
    "SRC-spdx-license-list": {
        "name": "SPDX license list", "source_type": "standards-authority",
        "authority": "SPDX Workgroup", "allowed_hosts": ["spdx.org"],
        "license": "CC0-1.0", "category": "knowledge", "restricted": False,
        "feed_url": "https://spdx.org/licenses/licenses.json", "feed_format": "direct-object",
        "feed_media_type": "application/json", "item_media_type": "application/json",
        "max_items_per_poll": 1, "max_feed_bytes": 5_000_000, "max_object_bytes": 5_000_000,
        "poll_interval_seconds": 86400,
    },
    "SRC-unicode-ucd": {
        "name": "Unicode Character Database", "source_type": "standards-authority",
        "authority": "Unicode Consortium", "allowed_hosts": ["www.unicode.org"],
        "license": "Unicode-3.0", "category": "knowledge", "restricted": False,
        "feed_url": "https://www.unicode.org/Public/zipped/latest/UCD.zip", "feed_format": "direct-object",
        "feed_media_type": "application/zip", "item_media_type": "application/zip",
        "max_items_per_poll": 1, "max_feed_bytes": 25_000_000, "max_object_bytes": 25_000_000,
        "force_security_audit": True, "poll_interval_seconds": 604800,
    },
    "SRC-mitre-cwe": {
        "name": "MITRE CWE latest catalog", "source_type": "security-standard",
        "authority": "The MITRE Corporation", "allowed_hosts": ["cwe.mitre.org"],
        "license": "CWE Terms of Use", "category": "knowledge", "restricted": False,
        "feed_url": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", "feed_format": "direct-object",
        "feed_media_type": "application/zip", "item_media_type": "application/zip",
        "max_items_per_poll": 1, "max_feed_bytes": 20_000_000, "max_object_bytes": 20_000_000,
        "force_security_audit": True, "poll_interval_seconds": 86400,
    },
    "SRC-sklearn-iris": {
        "name": "scikit-learn Iris dataset", "source_type": "curated-dataset",
        "authority": "scikit-learn maintainers", "allowed_hosts": ["raw.githubusercontent.com"],
        "license": "BSD-3-Clause", "category": "domain", "restricted": False,
        "feed_url": "https://raw.githubusercontent.com/scikit-learn/scikit-learn/main/sklearn/datasets/data/iris.csv",
        "feed_format": "direct-object", "feed_media_type": "text/csv", "item_media_type": "text/csv",
        "max_items_per_poll": 1, "max_feed_bytes": 1_000_000, "max_object_bytes": 1_000_000,
        "poll_interval_seconds": 604800,
    },
    "SRC-onnx-mnist": {
        "name": "ONNX MNIST model", "source_type": "curated-model",
        "authority": "ONNX model zoo maintainers", "allowed_hosts": ["media.githubusercontent.com"],
        "license": "Apache-2.0", "category": "domain", "restricted": False,
        "feed_url": "https://media.githubusercontent.com/media/onnx/models/main/validated/vision/classification/mnist/model/mnist-12.onnx",
        "feed_format": "direct-object", "feed_media_type": "application/octet-stream",
        "item_media_type": "application/octet-stream", "max_items_per_poll": 1,
        "max_feed_bytes": 50_000_000, "max_object_bytes": 50_000_000,
        "force_security_audit": True, "poll_interval_seconds": 604800,
    },
    "SRC-pypi-requests": {
        "name": "PyPI requests curated distributions", "source_type": "package-registry",
        "authority": "Python Packaging Authority and requests maintainers",
        "allowed_hosts": ["pypi.org", "files.pythonhosted.org"], "license": "Apache-2.0",
        "approved_licenses": ["Apache-2.0"], "project": "requests", "category": "packages",
        "restricted": False, "feed_url": "https://pypi.org/pypi/requests/json",
        "feed_format": "pypi-project-json", "max_items_per_poll": 2, "max_feed_bytes": 10_000_000,
        "max_object_bytes": 25_000_000, "force_security_audit": True, "poll_interval_seconds": 21600,
    },
    "SRC-pypi-pip": {
        "name": "PyPI pip curated distributions", "source_type": "package-registry",
        "authority": "Python Packaging Authority and pip maintainers",
        "allowed_hosts": ["pypi.org", "files.pythonhosted.org"], "license": "MIT",
        "approved_licenses": ["MIT"], "project": "pip", "category": "packages", "restricted": False,
        "feed_url": "https://pypi.org/pypi/pip/json", "feed_format": "pypi-project-json",
        "max_items_per_poll": 2, "max_feed_bytes": 10_000_000, "max_object_bytes": 50_000_000,
        "force_security_audit": True, "poll_interval_seconds": 21600,
    },
    "SRC-pypi-packaging": {
        "name": "PyPI packaging curated distributions", "source_type": "package-registry",
        "authority": "Python Packaging Authority and packaging maintainers",
        "allowed_hosts": ["pypi.org", "files.pythonhosted.org"], "license": "Apache-2.0 OR BSD-2-Clause",
        "approved_licenses": ["Apache-2.0 OR BSD-2-Clause"], "project": "packaging",
        "category": "packages", "restricted": False, "feed_url": "https://pypi.org/pypi/packaging/json",
        "feed_format": "pypi-project-json", "max_items_per_poll": 2, "max_feed_bytes": 10_000_000,
        "max_object_bytes": 25_000_000, "force_security_audit": True, "poll_interval_seconds": 21600,
    },
    "SRC-pypi-wheel": {
        "name": "PyPI wheel curated distributions", "source_type": "package-registry",
        "authority": "Python Packaging Authority and wheel maintainers",
        "allowed_hosts": ["pypi.org", "files.pythonhosted.org"], "license": "MIT",
        "approved_licenses": ["MIT"], "project": "wheel", "category": "packages", "restricted": False,
        "feed_url": "https://pypi.org/pypi/wheel/json", "feed_format": "pypi-project-json",
        "max_items_per_poll": 2, "max_feed_bytes": 10_000_000, "max_object_bytes": 25_000_000,
        "force_security_audit": True, "poll_interval_seconds": 21600,
    },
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
        restricted = bool(payload.get("restricted", False))
        acquisition_mode = str(payload.get("acquisition_mode", "metadata_only" if restricted else "artifact"))
        if acquisition_mode not in {"artifact", "metadata_only"}:
            raise ValueError("acquisition_mode must be artifact or metadata_only")
        normalized = {**payload, "allowed_hosts": sorted({str(x).lower() for x in hosts}),
                      "max_object_bytes": max_object, "restricted": restricted,
                      "acquisition_mode": acquisition_mode,
                      "force_security_audit": bool(payload.get("force_security_audit", False)),
                      "poll_interval_seconds": max(600, min(604800, int(payload.get("poll_interval_seconds", 600))))}
        for key in ("manifest_url", "feed_url"):
            if normalized.get(key): validate_url(normalized[key], normalized["allowed_hosts"], resolve=False)
        if normalized.get("feed_url"):
            normalized["feed_format"] = normalized.get("feed_format", "rss")
            if normalized["feed_format"] not in {
                "rss", "atom", "rfc-editor-rss", "github-release-atom", "json-list", "direct-object",
                "pypi-project-json"
            }:
                raise ValueError("unsupported governed feed_format")
            if normalized["feed_format"] == "json-list" and normalized.get("json_kind") not in {
                "huggingface-models", "huggingface-datasets", "datagov-packages"
            }:
                raise ValueError("json-list requires a supported json_kind")
            if normalized["feed_format"] == "github-release-atom" and not re.fullmatch(
                r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", str(normalized.get("github_repository", ""))
            ):
                raise ValueError("github-release-atom requires an exact owner/repository")
            if normalized["feed_format"] == "pypi-project-json":
                if not re.fullmatch(r"[A-Za-z0-9_.-]+", str(normalized.get("project", ""))):
                    raise ValueError("pypi-project-json requires an exact project")
                licenses = normalized.get("approved_licenses", [])
                if not isinstance(licenses, list) or not licenses or len(licenses) > 10:
                    raise ValueError("pypi-project-json requires a bounded approved_licenses list")
            normalized["max_items_per_poll"] = max(1, min(500, int(normalized.get("max_items_per_poll", 100))))
            feed_cap = 100_000_000 if normalized["feed_format"] == "direct-object" else 5_000_000
            normalized["max_feed_bytes"] = max(1024, min(feed_cap, int(normalized.get("max_feed_bytes", 1_000_000))))
        def apply(db: Any, rev: int) -> Any:
            at = utcnow(); old = db.execute("SELECT created_at FROM acquisition_sources WHERE id=?", (source_id,)).fetchone()
            db.execute("INSERT OR REPLACE INTO acquisition_sources VALUES(?,?,?,?,?,?,?)",
                       (source_id, canonical(normalized), 1, None, old[0] if old else at, at, rev))
            return {"source_id": source_id, "enabled": True, "policy": normalized,
                    "external_claims_trusted": False}
        return self.store.mutate("acquisition.source.register", context, apply)

    def seed_default_catalogs(self, context: MutationContext) -> dict[str, Any]:
        results = []
        for source_id, policy in DEFAULT_CATALOGS.items():
            child = MutationContext.for_payload(
                context.idempotency_key + ":" + source_id, self.store.revision, "library:source:" + source_id,
                context.actor, "acquisition.source.register", policy)
            results.append(self.register_source(source_id, policy, child)["data"])
        return {"schema": "arc.catalog-seed/v1", "registered": len(results), "sources": results,
                "external_claims_trusted": False, "automatic_execution": False}

    def retry_blocked_promotions(self, context: MutationContext) -> dict[str, Any]:
        """Retry only the exact cross-mount promotion failure fixed by the v3 CAS copier."""
        def apply(db: Any, rev: int) -> Any:
            rows = list(db.execute("""SELECT id,error FROM acquisition_jobs
                                    WHERE state='blocked' AND error LIKE '%Invalid cross-device link%' LIMIT 100"""))
            ids = [row["id"] for row in rows]
            if ids:
                marks = ",".join("?" for _ in ids)
                db.execute(f"UPDATE acquisition_jobs SET state='retry',error=NULL,updated_at=?,revision=? WHERE id IN ({marks})",
                           (utcnow(), rev, *ids))
            return {"retried": len(ids), "job_ids": ids,
                    "scope": "exact Invalid cross-device link promotion failures"}
        return self.store.mutate("acquisition.retry_blocked_promotions", context, apply)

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
        discoveries = {r["state"]: r["n"] for r in self.store.db.execute(
            "SELECT state,COUNT(*) n FROM acquisition_discoveries GROUP BY state")}
        from .storage_governance import acquisition_capacity
        physical = acquisition_capacity(self.vault, self.store.path.parent, 0)
        logical_allowed = self.store.storage_status()["automatic_acquisition_allowed"]
        return {"counts": counts, "discoveries": discoveries, "recent": recent, "sources": self.sources()["count"],
                "vault": str(self.vault), "automatic_allowed": logical_allowed and physical["allowed"],
                "logical_acquisition_allowed": logical_allowed, "physical_storage": physical,
                "quarantine_mount": {"separate": bool(mount), "noexec": "noexec" in mount_options,
                                     "nosuid": "nosuid" in mount_options, "nodev": "nodev" in mount_options}}

    def _fetch_feed(self, source: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
        policy = source["payload"]; url = str(policy["feed_url"])
        network = validate_url(url, policy["allowed_hosts"])
        opener = urllib.request.build_opener(_Redirects(policy["allowed_hosts"]),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        request = urllib.request.Request(url, headers={"User-Agent": "ARC-Library/0.6 Smith-reviewed feed poller"})
        limit = int(policy["max_feed_bytes"])
        with opener.open(request, timeout=60) as response:
            final_url = response.geturl(); validate_url(final_url, policy["allowed_hosts"])
            length = response.headers.get("Content-Length")
            if length and int(length) > limit: raise ValueError("feed Content-Length exceeds source policy")
            raw = response.read(limit + 1)
            if len(raw) > limit: raise ValueError("feed exceeds source policy")
        return raw, {"url": final_url, "network": network, "bytes": len(raw),
                     "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}

    @staticmethod
    def _feed_items(raw: bytes, policy: dict[str, Any]) -> list[dict[str, Any]]:
        feed_format = policy["feed_format"]
        if feed_format == "direct-object":
            value = "sha256:" + hashlib.sha256(raw).hexdigest()
            return [{"title": str(policy["name"])[:500], "url": str(policy["feed_url"]),
                     "key": value, "published": "", "expected_digest": value,
                     "media_type": str(policy.get("item_media_type", "application/octet-stream"))}]
        if feed_format == "json-list":
            document = json.loads(raw)
            kind = policy["json_kind"]; rows: list[dict[str, Any]] = []
            if kind in {"huggingface-models", "huggingface-datasets"}:
                if not isinstance(document, list): raise ValueError("Hugging Face catalog is not a list")
                prefix = "datasets/" if kind == "huggingface-datasets" else ""
                for entry in document:
                    if not isinstance(entry, dict): continue
                    item_id = str(entry.get("id") or entry.get("modelId") or "")[:500]
                    if not item_id or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", item_id): continue
                    rows.append({"title": item_id, "url": f"https://huggingface.co/{prefix}{item_id}",
                                 "key": item_id + ":" + str(entry.get("lastModified") or "unknown"),
                                 "published": str(entry.get("lastModified") or "")[:100],
                                 "metadata": entry})
            else:
                entries = document.get("result", {}).get("results", []) if isinstance(document, dict) else []
                for entry in entries:
                    if not isinstance(entry, dict): continue
                    item_id = str(entry.get("name") or entry.get("identifier") or "")[:300]
                    if not item_id or not re.fullmatch(r"[A-Za-z0-9_.-]+", item_id): continue
                    rows.append({"title": str(entry.get("title") or item_id)[:500],
                                 "url": "https://catalog.data.gov/dataset/" + item_id,
                                 "key": item_id + ":" + str(entry.get("metadata_modified") or "unknown"),
                                 "published": str(entry.get("metadata_modified") or "")[:100],
                                 "metadata": entry})
            return rows[:int(policy["max_items_per_poll"])]
        if feed_format == "pypi-project-json":
            document = json.loads(raw)
            if not isinstance(document, dict) or not isinstance(document.get("info"), dict):
                raise ValueError("PyPI project document is malformed")
            info = document["info"]
            project = str(policy["project"])
            if str(info.get("name", "")).lower().replace("_", "-") != project.lower().replace("_", "-"):
                raise PermissionError("PyPI project identity differs from source policy")
            asserted_license = str(info.get("license_expression") or info.get("license") or "").strip()
            approved = {str(item).strip() for item in policy["approved_licenses"]}
            license_ok = asserted_license in approved
            rows = []
            for entry in document.get("urls", []):
                if not isinstance(entry, dict) or entry.get("packagetype") not in {"bdist_wheel", "sdist"}:
                    continue
                url = str(entry.get("url", "")); sha = str((entry.get("digests") or {}).get("sha256", ""))
                filename = str(entry.get("filename", ""))[:500]
                if not url or not re.fullmatch(r"[0-9a-f]{64}", sha) or not filename:
                    continue
                rows.append({"title": filename, "url": url,
                             "key": project + ":" + str(info.get("version", "")) + ":" + sha,
                             "published": str(entry.get("upload_time_iso_8601") or "")[:100],
                             "expected_digest": "sha256:" + sha,
                             "media_type": "application/zip" if filename.endswith(".whl") else "application/gzip",
                             "policy_hold": None if license_ok else "license-metadata-not-approved",
                             "metadata": {"project": project, "version": info.get("version"),
                                          "license_assertion": asserted_license, "packagetype": entry.get("packagetype")}})
            return rows[:int(policy["max_items_per_poll"])]
        upper = raw[:4096].upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            raise PermissionError("feed contains prohibited XML declarations")
        root = ET.fromstring(raw)
        rows = []
        if feed_format in {"rss", "rfc-editor-rss"}:
            nodes = root.findall("./channel/item")
            for node in nodes:
                rows.append({"title": (node.findtext("title") or "")[:500],
                             "url": (node.findtext("link") or "").strip(),
                             "key": (node.findtext("guid") or node.findtext("link") or "").strip(),
                             "published": (node.findtext("pubDate") or "")[:100]})
        else:
            ns = {"a": "http://www.w3.org/2005/Atom"}
            for node in root.findall("a:entry", ns):
                link = node.find("a:link", ns); url = link.get("href", "") if link is not None else ""
                rows.append({"title": (node.findtext("a:title", "", ns) or "")[:500], "url": url.strip(),
                             "key": (node.findtext("a:id", "", ns) or url).strip(),
                             "published": (node.findtext("a:updated", "", ns) or "")[:100]})
        return rows[:int(policy["max_items_per_poll"])]

    def poll(self, source_id: str, context: MutationContext) -> dict[str, Any]:
        source = self._source(source_id); policy = source["payload"]
        if not source["enabled"]: raise PermissionError("acquisition source is disabled")
        if not policy.get("feed_url"): raise ValueError("source has no continuous feed")
        from .storage_governance import ACQUISITION_STATE_ALLOWANCE, require_capacity
        require_capacity(self.store.path.parent,
                         ACQUISITION_STATE_ALLOWANCE + 4 * int(policy["max_feed_bytes"]))
        raw, feed_receipt = self._fetch_feed(source)
        items = self._feed_items(raw, policy)
        from .integrity import classify_injected_content
        feed_risk = classify_injected_content(raw[:1_048_576], Path(feed_receipt["url"]).name,
                                              str(policy.get("feed_media_type", "application/octet-stream")))
        reviewed = []
        for item in items:
            url = item["url"]
            if item.get("policy_hold"):
                reviewed.append({**item, "state": "held", "risk": {"hostile": False, "severity": "high",
                    "signals": [{"kind": item["policy_hold"], "severity": "high"}]}}); continue
            if policy["feed_format"] == "rfc-editor-rss":
                match = re.fullmatch(r"https://www\.rfc-editor\.org/info/rfc([0-9]+)/?", url)
                if not match:
                    reviewed.append({**item, "state": "held", "risk": {"hostile": True, "severity": "high",
                                            "signals": [{"kind": "unexpected-rfc-feed-link", "severity": "high"}]}}); continue
                url = f"https://www.rfc-editor.org/rfc/rfc{match.group(1)}.txt"
            elif policy["feed_format"] == "github-release-atom":
                repo = str(policy["github_repository"])
                prefix = f"https://github.com/{repo}/releases/tag/"
                if not url.startswith(prefix):
                    reviewed.append({**item, "state": "held", "risk": {"hostile": True, "severity": "high",
                                            "signals": [{"kind": "unexpected-github-release-link", "severity": "high"}]}}); continue
                tag = urllib.parse.unquote(url[len(prefix):])
                if not tag or "/" in tag or ".." in tag:
                    reviewed.append({**item, "state": "held", "risk": {"hostile": True, "severity": "high",
                                            "signals": [{"kind": "unsafe-release-tag", "severity": "high"}]}}); continue
                url = f"https://github.com/{repo}/archive/refs/tags/{urllib.parse.quote(tag, safe='._-')}.tar.gz"
            try:
                validate_url(url, policy["allowed_hosts"], resolve=False)
                risk = classify_injected_content((item["title"] + "\n" + url).encode(), Path(url).name, "text/plain")
                if feed_risk["hostile"]:
                    risk = feed_risk
                if risk["hostile"] or (risk["active_content"] and not policy.get("force_security_audit")):
                    state = "held"
                elif policy["acquisition_mode"] == "metadata_only":
                    state = "metadata"
                else:
                    state = "queue"
            except Exception as exc:
                risk = {"hostile": True, "severity": "critical", "signals": [
                    {"kind": "feed-policy-violation", "severity": "critical", "error_type": type(exc).__name__}]}
                state = "held"
            reviewed.append({**item, "url": url, "state": state, "risk": risk})
        def apply(db: Any, rev: int) -> Any:
            at = utcnow(); queued = held = duplicate = metadata = 0
            for item in reviewed:
                base_key = item["key"] or item["url"]
                review_engine = item["risk"].get("engine", "unknown")
                key = base_key + "#review=" + review_engine
                discovery_id = "DISC-" + digest({"source": source_id, "key": key})[:32]
                if db.execute("SELECT 1 FROM acquisition_discoveries WHERE id=?", (discovery_id,)).fetchone():
                    duplicate += 1; continue
                expected = item.get("expected_digest")
                prior_job = db.execute("""SELECT id FROM acquisition_jobs WHERE source_id=? AND url=?
                  AND COALESCE(expected_digest,'')=COALESCE(?, '')""",
                  (source_id, item["url"], expected)).fetchone()
                state = "duplicate" if prior_job else item["state"]
                db.execute("INSERT INTO acquisition_discoveries VALUES(?,?,?,?,?,?,?,?,?)",
                    (discovery_id, source_id, key, item["url"], state, canonical(item["risk"]),
                     canonical({"title": item["title"], "published": item["published"], "feed": feed_receipt,
                                "metadata": item.get("metadata", {})}), at, rev))
                if state == "queue":
                    job_id = "ACQ-" + digest({"source": source_id, "url": item["url"], "expected": expected})[:32]
                    db.execute("""INSERT INTO acquisition_jobs(id,source_id,url,expected_digest,category,max_bytes,
                      media_type,license,state,attempts,not_before,created_at,updated_at,revision)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (job_id, source_id, item["url"], expected, policy["category"], policy["max_object_bytes"],
                       item.get("media_type") or policy.get("item_media_type") or "application/octet-stream",
                       policy["license"], "queued", 0, None, at, at, rev)); queued += 1
                elif state == "held": held += 1
                elif state == "metadata": metadata += 1
                else: duplicate += 1
                item_assertion_id = "ASR-discovery-" + digest({"source": source_id, "key": key})[:32]
                item_value = {"title": item["title"], "url": item["url"], "published": item["published"],
                              "metadata": item.get("metadata", {}), "disposition": state}
                item_document = {"subject_id": source_id, "predicate": "catalog_discovery", "value": item_value,
                                 "source_id": source_id, "source_type": policy["source_type"],
                                 "acquisition_method": "bounded HTTPS catalog poll", "valid_from": at}
                db.execute("INSERT INTO assertions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (item_assertion_id, source_id, "catalog_discovery", canonical(item_value), "claim", source_id,
                   policy["source_type"], item_document["acquisition_method"], discovery_id, context.actor,
                   policy.get("authority"), at, None, at, canonical([feed_receipt, item["risk"]]),
                   "sha256:" + digest(item_document), .6, "live", policy.get("jurisdiction"),
                   canonical({"license": policy["license"], "metadata_only": state == "metadata"}), None,
                   "poll continuously", "unknown", None, None, SCHEMA, self.store._signature(item_document), rev))
            assertion_id = "ASR-feed-" + uuid.uuid4().hex
            document = {"subject_id": source_id, "predicate": "feed_observation",
                        "value": {"digest": feed_receipt["digest"], "items": len(items)},
                        "source_id": source_id, "source_type": policy["source_type"],
                        "acquisition_method": "bounded HTTPS feed poll", "evidence": [feed_receipt],
                        "valid_from": at, "valid_to": None}
            db.execute("INSERT INTO assertions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (assertion_id, source_id, "feed_observation", canonical(document["value"]), "claim", source_id,
               policy["source_type"], document["acquisition_method"], feed_receipt["digest"], context.actor,
               policy.get("authority"), at, None, at, canonical([feed_receipt]), "sha256:" + digest(document),
               .7, "live", policy.get("jurisdiction"), canonical({"license": policy["license"]}), None,
               "poll continuously", "unknown", None, None, SCHEMA, self.store._signature(document), rev))
            db.execute("UPDATE acquisition_sources SET last_polled_at=?,updated_at=?,revision=? WHERE id=?",
                       (at, at, rev, source_id))
            return {"source_id": source_id, "feed": feed_receipt, "observed": len(items),
                    "queued": queued, "metadata": metadata, "held": held, "duplicate": duplicate,
                    "assertion_id": assertion_id, "feed_risk": feed_risk,
                    "smith_reviewed": len(reviewed)}
        return self.store.mutate("acquisition.poll", context, apply)

    def _claim(self, context: MutationContext) -> dict[str, Any]:
        def apply(db: Any, rev: int) -> Any:
            row = db.execute("""SELECT * FROM acquisition_jobs WHERE state IN ('queued','retry')
              AND (not_before IS NULL OR not_before<=?) ORDER BY created_at,id LIMIT 1""", (utcnow(),)).fetchone()
            if not row: return {"claimed": False}
            from .storage_governance import require_acquisition_capacity
            require_acquisition_capacity(self.vault, self.store.path.parent, int(row["max_bytes"]))
            db.execute("UPDATE acquisition_jobs SET state='downloading',attempts=attempts+1,updated_at=?,revision=? WHERE id=?",
                       (utcnow(), rev, row["id"]))
            return {"claimed": True, "job": dict(row)}
        return self.store.mutate("acquisition.claim", context, apply)

    def _download(self, job: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
        from .storage_governance import require_acquisition_capacity
        require_acquisition_capacity(self.vault, self.store.path.parent, int(job["max_bytes"]))
        policy = source["payload"]
        network = validate_url(job["url"], policy["allowed_hosts"])
        self.quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.objects.mkdir(parents=True, exist_ok=True, mode=0o750)
        part = self.quarantine / (job["id"] + ".part-" + uuid.uuid4().hex)
        opener = urllib.request.build_opener(_Redirects(policy["allowed_hosts"]),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        request = urllib.request.Request(job["url"], headers={"User-Agent": "ARC-Library/0.5 (+governed acquisition)"})
        total = 0; sha = hashlib.sha256(); inspection = b""; final_url = job["url"]; media = job.get("media_type")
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
                        if len(inspection) < 1_048_576: inspection += chunk[:1_048_576-len(inspection)]
                        sha.update(chunk); handle.write(chunk)
                    handle.flush(); os.fsync(handle.fileno())
            value = sha.hexdigest(); expected = job.get("expected_digest")
            if expected and value != SHA256.fullmatch(expected).group(1): raise ValueError("download digest does not match expected digest")
            scanner = os.environ.get("ARC_LIBRARY_SCANNER", shutil.which("clamscan") or "")
            if not scanner: raise RuntimeError("malware scanner unavailable; object remains quarantined")
            scan = subprocess.run([scanner, "--no-summary", str(part)], text=True, capture_output=True, timeout=600,
                                  env=child_env())
            scan_evidence = {"engine": Path(scanner).name, "exit": scan.returncode,
                             "output_digest": "sha256:" + hashlib.sha256((scan.stdout + scan.stderr).encode()).hexdigest()}
            if scan.returncode == 1: raise PermissionError("malware scanner reported an infected object")
            if scan.returncode != 0: raise RuntimeError(f"malware scanner failed with exit {scan.returncode}")
            name = Path(urllib.parse.urlsplit(final_url).path).name
            executable = _is_executable(Path(name), media, inspection[:512])
            from .integrity import classify_injected_content
            smith = classify_injected_content(inspection, name, media or "")
            active = executable or smith["active_content"] or bool(policy.get("force_security_audit"))
            if policy.get("force_security_audit") and not smith["active_content"]:
                forced_severity = smith["severity"] if smith["severity"] in {"high", "critical"} else "medium"
                smith = {**smith, "active_content": True, "severity": forced_severity,
                         "signals": [*smith["signals"], {"kind": "policy-mandated-security-audit",
                                                          "severity": "medium"}]}
            if smith["hostile"]:
                target = self.quarantine / ("sha256-" + value)
                disposition = "smith_quarantined"
            elif active:
                target = self.quarantine / ("sha256-" + value)
                disposition = "audit_staged"
            else:
                target = self.objects / value[:2] / value[2:4] / value
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
                disposition = "vaulted"
            if target.exists():
                part.unlink()
            elif disposition == "vaulted":
                # Quarantine is intentionally a separate bind-mount boundary. Copy into a
                # same-directory temporary CAS object, verify the copy, then rename atomically.
                temp_target = target.parent / (".promote-" + uuid.uuid4().hex)
                copied = hashlib.sha256()
                try:
                    src_fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW)
                    dst_fd = os.open(temp_target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
                    with os.fdopen(src_fd, "rb") as src, os.fdopen(dst_fd, "wb") as dst:
                        while True:
                            chunk = src.read(1024 * 1024)
                            if not chunk: break
                            copied.update(chunk); dst.write(chunk)
                        dst.flush(); os.fsync(dst.fileno())
                    if copied.hexdigest() != value:
                        raise OSError("CAS promotion copy digest mismatch")
                    os.replace(temp_target, target)
                    directory_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try: os.fsync(directory_fd)
                    finally: os.close(directory_fd)
                    part.unlink()
                finally:
                    if temp_target.exists(): temp_target.unlink()
            else:
                os.replace(part, target)
            return {"ok": True, "digest": "sha256:" + value, "bytes": total,
                    "path": str(target), "media_type": media or mimetypes.guess_type(final_url)[0],
                    "executable": active, "disposition": disposition, "network": network,
                    "final_url": final_url, "scan": scan_evidence, "smith": smith}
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
                       "source_job": job["id"], "source_url": job["url"],
                       "license_assertion": job["license"], "smith_preflight": outcome.get("smith", {})}
            old = db.execute("SELECT id FROM entities WHERE id=?", (artifact_id,)).fetchone()
            if not old:
                db.execute("INSERT INTO entities VALUES(?,?,?,?,?,?,?,?)",
                           (artifact_id, "artifact", SCHEMA, canonical(payload),
                            "quarantined" if outcome["disposition"] in {"audit_staged", "smith_quarantined"} else "active",
                            rev, now, now))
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
            if outcome["executable"] or outcome["disposition"] == "smith_quarantined":
                security_id = "SEC-" + value
                if not db.execute("SELECT 1 FROM security_subjects WHERE id=?", (security_id,)).fetchone():
                    hostile = outcome["disposition"] == "smith_quarantined"
                    db.execute("INSERT INTO security_subjects VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (security_id, outcome["digest"], None, None, "sha256:" + digest([]), None, None, None,
                       None, "minimal", "suspected" if hostile else "awaiting_audit", 1,
                       canonical(outcome.get("smith", {}).get("signals", [])),
                       canonical([outcome["scan"], outcome.get("smith", {})]), now, rev))
                    db.execute("INSERT INTO audit_queue VALUES(?,?,?,?,?,?)",
                               (security_id, "Smith hostile injection finding" if hostile else "new active acquisition",
                                100 if hostile else 60, "blocked" if hostile else "queued", now, rev))
            receipt_id = "ACQR-" + uuid.uuid4().hex
            receipt = {"job_id": job["id"], "artifact_id": artifact_id, "assertion_id": assertion_id,
                       "security_id": security_id, **outcome}
            final_state = "quarantined" if outcome["disposition"] == "smith_quarantined" else "complete"
            db.execute("INSERT INTO acquisition_receipts VALUES(?,?,?,?,?,?)",
                       (receipt_id, job["id"], final_state, canonical(receipt), now, rev))
            db.execute("""UPDATE acquisition_jobs SET state=?,artifact_id=?,content_digest=?,bytes=?,
              disposition=?,error=NULL,updated_at=?,revision=? WHERE id=?""",
              (final_state, artifact_id, outcome["digest"], outcome["bytes"], outcome["disposition"], now, rev, job["id"]))
            return {"receipt_id": receipt_id, "state": final_state, **receipt}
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

    def _replay_acquisition(self, job: dict[str, Any], context: MutationContext) -> dict[str, Any]:
        """Never repeat an external download when a claim was already committed."""
        job_id = job["id"]
        keys = (context.idempotency_key + ":finalize:" + job_id,
                context.idempotency_key + ":fail:" + job_id)
        rows = self.store.db.execute(
            "SELECT idempotency_key,operation,result_json FROM idempotency WHERE idempotency_key IN (?,?)",
            keys).fetchall()
        if len(rows) != 1:
            raise PermissionError("acquisition claim already recorded; reconcile unresolved outcome before retry")
        row = rows[0]
        expected_operation = "acquisition.finalize" if row["idempotency_key"] == keys[0] else "acquisition.fail"
        result = json.loads(row["result_json"])
        if (row["operation"] != expected_operation or result.get("operation") != expected_operation or
                result.get("data", {}).get("job_id") != job_id):
            raise PermissionError("acquisition replay receipt does not match claimed job")
        return {**result, "idempotent_replay": True}

    def run_one(self, context: MutationContext) -> dict[str, Any]:
        from .storage_governance import acquisition_lock
        with acquisition_lock(self.vault, self.store.path.parent):
            return self._run_one_locked(context)

    def _run_one_locked(self, context: MutationContext) -> dict[str, Any]:
        storage = self.store.storage_status()
        if not storage["automatic_acquisition_allowed"]:
            raise PermissionError("automatic acquisition is stopped at 90% storage utilization")
        claim = self._claim(context)
        if not claim["data"]["claimed"]: return {"state": "idle", "claimed": False, "revision": claim["revision"]}
        job = claim["data"]["job"]
        if claim["idempotent_replay"]:
            return self._replay_acquisition(job, context)
        source = self._source(job["source_id"])
        category = storage["categories"][job["category"]]
        if category["used"] + int(job["max_bytes"]) > category["budget"]:
            return self._fail(job, PermissionError("category budget would be exceeded"), context)
        try:
            return self._finalize(job, self._download(job, source), context)
        except Exception as exc:
            return self._fail(job, exc, context)
