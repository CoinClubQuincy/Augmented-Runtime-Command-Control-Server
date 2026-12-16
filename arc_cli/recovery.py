from __future__ import annotations

"""Non-destructive Alexandria backup, restore, revocation, and quarantine drills."""

import datetime as dt
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .library import LibraryStore, MutationContext, digest, utcnow
from .procenv import child_env


def _sha(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return "sha256:" + value.hexdigest()


def _run(command: list[str], timeout: int = 300) -> dict[str, Any]:
    try:
        result = subprocess.run(command, text=True, capture_output=True, timeout=timeout,
                                env=child_env(arc_config=True))
        output = (result.stdout + "\n" + result.stderr).strip()
        return {"command": command[:3], "exit": result.returncode,
                "output_digest": "sha256:" + hashlib.sha256(output.encode()).hexdigest(),
                "output_tail": output[-500:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"command": command[:3], "exit": None, "error": type(exc).__name__}


def key_fingerprint(key: bytes) -> str:
    """Identifies a signing key without revealing it (HMAC under the key itself)."""
    return "hmac-sha256:" + hmac.new(key, b"arc-recovery-key-fingerprint", hashlib.sha256).hexdigest()


def backup_and_restore(store: LibraryStore, backup_dir: Path, scratch_root: Path) -> tuple[dict, dict]:
    """Back up the Library database and prove it restores, in scratch, with a valid chain.

    A store whose signing key lives in the key service (or the credential broker) backs up the
    database only: the backup records which key signs it (name and fingerprint) and the restore
    fetches that key from the service again. The key never lands in a backup directory. Only a
    legacy store with a key file next to its database still copies that file.
    """
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup_db = backup_dir / "library.sqlite3"
    destination = sqlite3.connect(backup_db)
    try:
        store.db.backup(destination)
    finally:
        destination.close()
    backup_db.chmod(0o600)
    backup = {"database": str(backup_db), "database_digest": _sha(backup_db), "revision": store.revision,
              "events": store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
              "assertions": store.db.execute("SELECT COUNT(*) FROM assertions").fetchone()[0],
              "key_fingerprint": key_fingerprint(store._key)}
    if store._keys is not None:
        backup["key_source"] = "key-service:library-signing-key"
        backup_key = None
    else:
        source_key = store.path.with_suffix(".signing-key")
        if not source_key.is_file():
            raise FileNotFoundError("Library signing key is unavailable for a verifiable recovery point")
        backup_key = backup_dir / "library.signing-key"
        shutil.copy2(source_key, backup_key)
        backup_key.chmod(0o600)
        backup["key_source"] = "file (legacy: move the key into the key service)"

    scratch_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch = Path(tempfile.mkdtemp(prefix="restore-", dir=scratch_root))
    restored_db = scratch / "library.sqlite3"
    shutil.copy2(backup_db, restored_db)
    restored_db.chmod(0o600)
    if backup_key is not None:
        restored_key = scratch / "library.signing-key"
        shutil.copy2(backup_key, restored_key)
        restored_key.chmod(0o600)
    with LibraryStore(str(restored_db), keys=store._keys) as restored:
        chain = restored.verify_chain()
        parity = {"revision": restored.revision == store.revision,
                  "events": restored.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == backup["events"],
                  "assertions": restored.db.execute("SELECT COUNT(*) FROM assertions").fetchone()[0] == backup["assertions"],
                  "key": key_fingerprint(restored._key) == backup["key_fingerprint"]}
    shutil.rmtree(scratch)
    restore = {"chain": chain, "parity": parity, "production_overwritten": False,
               "scratch_cleaned": not scratch.exists()}
    return backup, restore


def run_drill(store: LibraryStore, *, actor: str = "Captain-recovery-drill") -> dict[str, Any]:
    day = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
    started = utcnow()
    run_id = "".join(char for char in started if char.isdigit())
    vault = Path(os.environ.get("ARC_LIBRARY_VAULT", "/mnt/hdd/arc-library"))
    backup_dir = vault / "backups" / "library" / day / run_id
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch_root = Path(os.environ.get("ARC_RECOVERY_SCRATCH", "/srv/home-cloud/arc/recovery-drills"))
    backup, restore = backup_and_restore(store, backup_dir, scratch_root)
    chain = restore["chain"]; parity = restore["parity"]

    cas_checks = []
    for artifact in store.search("artifact")[:20]:
        payload = artifact["payload"]
        path = Path(str(payload.get("vault_path", "")))
        if path.is_file():
            actual = _sha(path)
            cas_checks.append({"artifact": artifact["id"], "match": actual == payload.get("content_digest"),
                               "actual": actual})
    mirror = _run(["git", "--git-dir=/mnt/hdd/arc-library/repository-mirrors/arc-control-plane.git",
                   "fsck", "--full"], timeout=300)

    fixture = vault / "quarantine" / ("ARC-QUARANTINE-ESCAPE-" + day)
    fixture.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    fixture.chmod(0o700)
    execution = _run([str(fixture)], timeout=10)
    fixture.unlink()
    mount_line = next((line for line in Path("/proc/mounts").read_text().splitlines()
                       if line.split()[1] == str(vault / "quarantine")), "")
    options = mount_line.split()[3].split(",") if mount_line else []
    quarantine = {"mount": bool(mount_line), "noexec": "noexec" in options, "nosuid": "nosuid" in options,
                  "nodev": "nodev" in options, "execution_denied": execution.get("exit") != 99,
                  "fixture_cleaned": not fixture.exists(), "execution_evidence": execution}

    base_id = "SEC-drill-base-" + run_id
    child_id = "SEC-drill-child-" + run_id
    base_digest = "sha256:" + hashlib.sha256(("base:" + run_id).encode()).hexdigest()
    child_digest = "sha256:" + hashlib.sha256(("child:" + run_id).encode()).hexdigest()
    for security_id, artifact_digest in ((base_id, base_digest), (child_id, child_digest)):
        context = MutationContext.for_payload("recovery-drill:" + run_id + ":intake:" + security_id,
            store.revision, "library:security:" + security_id, actor, "security.intake", artifact_digest)
        store.intake_security(security_id, artifact_digest, "sha256:" + hashlib.sha256(b"drill-deps").hexdigest(), context,
                              profile="synthetic-revocation-drill")
    relation_id = "REL-revocation-drill-" + run_id
    context = MutationContext.for_payload("recovery-drill:" + run_id + ":relation", store.revision,
        "library:relation:" + relation_id, actor, "relation.add", [child_id, base_id])
    store.add_relation(relation_id, child_id, base_id, "depends_on", context,
                       evidence=["synthetic non-production revocation drill"], confidence=1.0)
    context = MutationContext.for_payload("recovery-drill:" + run_id + ":revoke", store.revision,
        "library:security:" + base_id, actor, "security.revoke", base_id)
    revocation = store.revoke(base_id, context, "synthetic disaster-recovery propagation drill")["data"]
    states = {row["id"]: row["state"] for row in store.db.execute(
        "SELECT id,state FROM security_subjects WHERE id IN (?,?)", (base_id, child_id))}
    revocation["states"] = states
    revocation["passed"] = states == {base_id: "revoked", child_id: "revoked"}

    passed = (chain["valid"] and all(parity.values()) and restore["scratch_cleaned"] and
              quarantine["noexec"] and quarantine["nosuid"] and quarantine["nodev"] and
              quarantine["execution_denied"] and revocation["passed"] and mirror.get("exit") == 0 and
              all(item["match"] for item in cas_checks))
    report = {"schema": "arc.recovery-drill/v1", "started_at": started, "finished_at": utcnow(),
              "passed": passed, "backup": backup, "restore": restore, "cas": cas_checks,
              "repository_mirror": mirror, "quarantine_escape": quarantine,
              "revocation_propagation": revocation, "destructive_production_action": False}
    report["signature"] = store._signature({key: value for key, value in report.items() if key != "signature"})
    manifest = backup_dir / "drill-report.json"
    manifest.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    manifest.chmod(0o600)
    learning_context = MutationContext.for_payload("recovery-drill:" + run_id + ":learning", store.revision,
        "library:recovery:" + run_id, actor, "learning.record", report)
    store.record_learning("recovery", {"passed": passed, "manifest": str(manifest)},
                          [{"report_digest": _sha(manifest), "backup_digest": backup["database_digest"]}],
                          learning_context, occurred_at=report["finished_at"])
    return report
