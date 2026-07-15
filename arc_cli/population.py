from __future__ import annotations

"""Idempotent foundation population for the Alexandria capability graph."""

import hashlib
import os
import platform
from pathlib import Path
from typing import Any

from .library import LibraryStore, MutationContext, digest


def _environment() -> dict[str, Any]:
    mount = "unknown"
    try:
        mount = next((line for line in Path("/proc/mounts").read_text().splitlines()
                      if line.split()[1] == "/mnt/hdd/arc-library/quarantine"), "unknown")
    except OSError:
        pass
    body = {"os": platform.system(), "release": platform.release(), "architecture": platform.machine(),
            "python": platform.python_version(), "quarantine_mount": mount,
            "runtime": "ARC Library v3", "network_policy": "per-source exact HTTPS hosts"}
    return {**body, "snapshot_digest": "sha256:" + digest(body)}


def _entities() -> list[tuple[str, str, dict[str, Any]]]:
    return [
        ("OBJ-lawful-source-retention", "objective", {"title": "Retain lawful, reproducible source snapshots",
            "constraints": {"untrusted_by_default": True, "content_addressed": True, "offline": True},
            "operations": ["OP-acquire", "OP-verify", "OP-retain"],
            "capabilities": ["CAP-governed-acquisition", "CAP-security-qualification", "CAP-content-addressed-storage"],
            "interfaces": ["IF-https-source-v1", "IF-cas-sha256-v1"], "recipes": ["REC-acquire-vault-v1"]}),
        ("OBJ-replayable-operational-memory", "objective", {"title": "Preserve replayable institutional memory",
            "constraints": {"append_only": True, "bitemporal": True, "unknown_first_class": True},
            "operations": ["OP-observe", "OP-resolve"],
            "capabilities": ["CAP-bitemporal-memory", "CAP-decision-replay"]}),
        ("OBJ-recover-library", "objective", {"title": "Recover ARC Library without losing canonical history",
            "constraints": {"restore_tested": True, "indexes_rebuildable": True},
            "operations": ["OP-backup", "OP-restore"], "capabilities": ["CAP-library-recovery"]}),
        ("OP-acquire", "operation", {"outcome": "Acquire an allowlisted object under bounded policy"}),
        ("OP-verify", "operation", {"outcome": "Verify provenance, digest, malware, and policy evidence"}),
        ("OP-retain", "operation", {"outcome": "Retain immutable content-addressed bytes"}),
        ("OP-observe", "operation", {"outcome": "Append an external observation as an assertion"}),
        ("OP-resolve", "operation", {"outcome": "Resolve objectives with replayable uncertainty"}),
        ("OP-backup", "operation", {"outcome": "Create a verified offline recovery point"}),
        ("OP-restore", "operation", {"outcome": "Restore and verify canonical state without production overwrite"}),
        ("CAP-governed-acquisition", "capability", {"title": "Governed continuous acquisition", "functional_coverage": 90,
            "interface_recipe_coverage": 90, "environment_coverage": 80, "security_freshness": 90,
            "confidence": .9, "production_evidence": 80, "recovery_success": 80, "rollback_tested": True}),
        ("CAP-security-qualification", "capability", {"title": "Tiered inert artifact qualification", "functional_coverage": 80,
            "interface_recipe_coverage": 90, "environment_coverage": 80, "security_freshness": 100,
            "confidence": .85, "production_evidence": 60, "recovery_success": 80, "rollback_tested": True}),
        ("CAP-content-addressed-storage", "capability", {"title": "SHA-256 content-addressed storage", "functional_coverage": 95,
            "interface_recipe_coverage": 90, "environment_coverage": 90, "security_freshness": 85,
            "confidence": .95, "production_evidence": 90, "recovery_success": 90, "rollback_tested": True}),
        ("CAP-bitemporal-memory", "capability", {"title": "Append-only bitemporal assertion memory", "functional_coverage": 90,
            "interface_recipe_coverage": 90, "environment_coverage": 85, "security_freshness": 90,
            "confidence": .9, "production_evidence": 80, "recovery_success": 90, "rollback_tested": True}),
        ("CAP-decision-replay", "capability", {"title": "Signed decision replay and comparison", "functional_coverage": 80,
            "interface_recipe_coverage": 80, "environment_coverage": 80, "security_freshness": 90,
            "confidence": .85, "production_evidence": 50, "recovery_success": 80, "rollback_tested": True}),
        ("CAP-integrity-monitoring", "capability", {"title": "Smith integrity and hostile-content monitoring", "functional_coverage": 85,
            "interface_recipe_coverage": 80, "environment_coverage": 80, "security_freshness": 100,
            "confidence": .85, "production_evidence": 80, "recovery_success": 75, "rollback_tested": True}),
        ("CAP-library-recovery", "capability", {"title": "Verified Library backup and recovery", "functional_coverage": 80,
            "interface_recipe_coverage": 85, "environment_coverage": 75, "security_freshness": 85,
            "confidence": .85, "production_evidence": 60, "recovery_success": 90, "rollback_tested": True}),
        ("CAP-offline-orientation", "capability", {"title": "Offline human orientation and explanation", "functional_coverage": 70,
            "interface_recipe_coverage": 70, "environment_coverage": 80, "security_freshness": 80,
            "confidence": .8, "production_evidence": 50, "recovery_success": 70, "rollback_tested": True}),
        ("IF-https-source-v1", "interface", {"protocol": "HTTPS", "constraints": {"exact_hosts": True, "public_ip": True,
            "redirect_revalidation": True, "credentials_in_url": False}}),
        ("IF-cas-sha256-v1", "interface", {"identity": "sha256", "atomic_promotion": True,
            "cross_mount_copy_verify": True, "duplicate_semantics": "content identity"}),
        ("IF-assertion-v3", "interface", {"schema": "arc.registry/v3", "bitemporal": True,
            "confidence_decay": True, "unknown_first_class": True}),
        ("IF-security-evidence-v1", "interface", {"tiers": [0, 1, 2, 3, 4, 5],
            "scope": ["artifact", "dependency", "environment", "profile"], "promotion_separate": True}),
        ("IF-decision-trace-v1", "interface", {"signed": True, "replay": True, "compare": True,
            "optionality_weight": .2, "candidate_set_complete": True}),
        ("REC-acquire-vault-v1", "recipe", {"version": 1, "steps": [{"id": "discover"}, {"id": "assert"},
            {"id": "download"}, {"id": "scan"}, {"id": "vault-or-stage"}, {"id": "receipt"}],
            "edges": [["discover", "assert"], ["assert", "download"], ["download", "scan"],
                      ["scan", "vault-or-stage"], ["vault-or-stage", "receipt"]],
            "rollback": "remove incomplete part; preserve assertion and failure receipt", "acceptance": "digest and chain verify"}),
        ("REC-qualify-promote-v1", "recipe", {"version": 1, "steps": [{"id": "static"}, {"id": "sandbox"},
            {"id": "adversarial"}, {"id": "runtime-scope"}, {"id": "human-promotion"}],
            "edges": [["static", "sandbox"], ["sandbox", "adversarial"], ["adversarial", "runtime-scope"],
                      ["runtime-scope", "human-promotion"]], "artifact_execution": False,
            "acceptance": "no open high or blocking finding"}),
        ("REC-revoke-contain-v1", "recipe", {"version": 1, "steps": [{"id": "detect"}, {"id": "hold"},
            {"id": "closure"}, {"id": "revoke"}, {"id": "verify"}],
            "edges": [["detect", "hold"], ["hold", "closure"], ["closure", "revoke"], ["revoke", "verify"]],
            "automatic_process_kill": False, "authority": "Captain plus authorized worker"}),
        ("REC-backup-restore-v1", "recipe", {"version": 1, "steps": [{"id": "snapshot"}, {"id": "hash"},
            {"id": "offline-copy"}, {"id": "restore-scratch"}, {"id": "verify-chain"}],
            "edges": [["snapshot", "hash"], ["hash", "offline-copy"], ["offline-copy", "restore-scratch"],
                      ["restore-scratch", "verify-chain"]], "production_overwrite": False}),
        ("IMP-arc-library-v3", "implementation", {"title": "ARC Library v3 control plane", "qualified": True,
            "offline": True, "self_hosted": True, "critical_dependencies": ["python3", "sqlite3", "systemd"],
            "quality": 90, "cost_efficiency": 95, "reversibility": 90, "resilience": 80, "optionality": 95,
            "confidence": .9, "policy_eligible": True, "environment_compatible": True}),
        ("IMP-smith-integrity", "implementation", {"title": "Smith deterministic integrity reviewer", "qualified": True,
            "offline": True, "self_hosted": True, "critical_dependencies": ["python3", "clamav"],
            "quality": 85, "cost_efficiency": 90, "reversibility": 90, "resilience": 80, "optionality": 90,
            "confidence": .85, "policy_eligible": True, "environment_compatible": True}),
        ("IMP-hdd-sha256-cas", "implementation", {"title": "Local HDD SHA-256 vault", "qualified": True,
            "offline": True, "self_hosted": True, "critical_dependencies": ["local-hdd", "linux-vfs"],
            "quality": 85, "cost_efficiency": 95, "reversibility": 95, "resilience": 65, "optionality": 90,
            "confidence": .9, "policy_eligible": True, "environment_compatible": True}),
        ("IMP-sqlite-bitemporal", "implementation", {"title": "SQLite append-only operational memory", "qualified": True,
            "offline": True, "self_hosted": True, "critical_dependencies": ["sqlite3", "local-filesystem"],
            "quality": 85, "cost_efficiency": 95, "reversibility": 90, "resilience": 70, "optionality": 95,
            "confidence": .9, "policy_eligible": True, "environment_compatible": True}),
        ("IMP-git-hdd-mirror", "implementation", {"title": "Bare Git HDD recovery mirror", "qualified": True,
            "offline": True, "self_hosted": True, "critical_dependencies": ["git", "local-hdd"],
            "quality": 80, "cost_efficiency": 95, "reversibility": 95, "resilience": 75, "optionality": 95,
            "confidence": .9, "policy_eligible": True, "environment_compatible": True}),
        ("IMP-uv-source-retention", "implementation", {"title": "Inert uv source snapshot retention", "qualified": True,
            "offline": True, "self_hosted": True, "critical_dependencies": ["github", "local-hdd"],
            "quality": 80, "cost_efficiency": 85, "reversibility": 95, "resilience": 70, "optionality": 90,
            "confidence": .85, "policy_eligible": True, "environment_compatible": True}),
        ("IMP-curated-artifact-retention", "implementation", {"title": "Curated lawful artifact retention",
            "qualified": True, "offline": True, "self_hosted": True,
            "critical_dependencies": ["allowlisted-publisher", "local-hdd"],
            "quality": 85, "cost_efficiency": 90, "reversibility": 95, "resilience": 75,
            "optionality": 90, "confidence": .9, "policy_eligible": True,
            "environment_compatible": True}),
        ("IMP-upstream-metadata-only", "implementation", {"title": "Upstream metadata without payload retention",
            "qualified": False, "offline": False, "self_hosted": False, "critical_dependencies": ["public-internet", "upstream-provider"],
            "quality": 60, "cost_efficiency": 95, "reversibility": 100, "resilience": 45, "optionality": 60,
            "confidence": .8, "policy_eligible": True, "environment_compatible": True}),
        ("VER-arc-library-0.5.0", "version", {"version": "0.5.0", "registry": "arc.registry/v3"}),
        ("VER-smith-3", "version", {"version": "3", "classification": "compressed-aware"}),
        ("VER-cas-1", "version", {"version": "1", "identity": "sha256"}),
        ("VER-qualification-1", "version", {"version": "1", "tiers": [2, 3, 4, 5], "executes_subject": False}),
        ("VER-curated-retention-1", "version", {"version": "1", "selection": "exact qualified artifact digest"}),
        ("PACK-alexandria-minimal", "pack", {"profile": "minimal", "capabilities": ["CAP-governed-acquisition", "CAP-bitemporal-memory"]}),
        ("PACK-alexandria-offline", "pack", {"profile": "offline", "capabilities": ["CAP-content-addressed-storage", "CAP-library-recovery", "CAP-offline-orientation"]}),
        ("PACK-alexandria-full", "pack", {"profile": "full", "capabilities": ["CAP-governed-acquisition", "CAP-security-qualification",
            "CAP-content-addressed-storage", "CAP-bitemporal-memory", "CAP-decision-replay", "CAP-integrity-monitoring", "CAP-library-recovery"]}),
        ("PACK-alexandria-restricted", "pack", {"profile": "restricted", "capabilities": ["CAP-bitemporal-memory", "CAP-integrity-monitoring"]}),
        ("POL-untrusted-assertions", "policy", {"rule": "All external information enters as an untrusted assertion"}),
        ("POL-license-bound-payload", "policy", {"rule": "Payload acquisition requires an exact source policy and license assertion"}),
        ("POL-noexec-quarantine", "policy", {"rule": "Unaudited active content remains on noexec,nosuid,nodev storage"}),
        ("POL-captain-containment", "policy", {"rule": "Smith reports and requests; Captain and authorized workers execute exact containment"}),
        ("ENV-arc-host-20260715", "environment", _environment()),
    ]


def _relations() -> list[tuple[str, str, str, str]]:
    raw = [
        ("OBJ-lawful-source-retention", "OP-acquire", "requires_operation"),
        ("OBJ-lawful-source-retention", "OP-verify", "requires_operation"),
        ("OBJ-lawful-source-retention", "OP-retain", "requires_operation"),
        ("OBJ-replayable-operational-memory", "OP-observe", "requires_operation"),
        ("OBJ-replayable-operational-memory", "OP-resolve", "requires_operation"),
        ("OBJ-recover-library", "OP-backup", "requires_operation"),
        ("OBJ-recover-library", "OP-restore", "requires_operation"),
        ("OP-acquire", "CAP-governed-acquisition", "requires_capability"),
        ("OP-verify", "CAP-security-qualification", "requires_capability"),
        ("OP-retain", "CAP-content-addressed-storage", "requires_capability"),
        ("OP-observe", "CAP-bitemporal-memory", "requires_capability"),
        ("OP-resolve", "CAP-decision-replay", "requires_capability"),
        ("OP-backup", "CAP-library-recovery", "requires_capability"),
        ("OP-restore", "CAP-library-recovery", "requires_capability"),
        ("CAP-governed-acquisition", "IF-https-source-v1", "uses_interface"),
        ("CAP-content-addressed-storage", "IF-cas-sha256-v1", "uses_interface"),
        ("CAP-bitemporal-memory", "IF-assertion-v3", "uses_interface"),
        ("CAP-security-qualification", "IF-security-evidence-v1", "uses_interface"),
        ("CAP-decision-replay", "IF-decision-trace-v1", "uses_interface"),
        ("CAP-governed-acquisition", "IMP-arc-library-v3", "implemented_by"),
        ("CAP-governed-acquisition", "IMP-curated-artifact-retention", "implemented_by"),
        ("CAP-security-qualification", "IMP-smith-integrity", "implemented_by"),
        ("CAP-integrity-monitoring", "IMP-smith-integrity", "implemented_by"),
        ("CAP-content-addressed-storage", "IMP-hdd-sha256-cas", "implemented_by"),
        ("CAP-bitemporal-memory", "IMP-sqlite-bitemporal", "implemented_by"),
        ("CAP-library-recovery", "IMP-git-hdd-mirror", "implemented_by"),
        ("CAP-governed-acquisition", "REC-acquire-vault-v1", "orchestrated_by"),
        ("CAP-security-qualification", "REC-qualify-promote-v1", "orchestrated_by"),
        ("CAP-integrity-monitoring", "REC-revoke-contain-v1", "orchestrated_by"),
        ("CAP-library-recovery", "REC-backup-restore-v1", "orchestrated_by"),
        ("IMP-arc-library-v3", "VER-arc-library-0.5.0", "has_version"),
        ("IMP-smith-integrity", "VER-smith-3", "has_version"),
        ("IMP-hdd-sha256-cas", "VER-cas-1", "has_version"),
        ("IMP-uv-source-retention", "VER-qualification-1", "qualified_by_version"),
        ("IMP-curated-artifact-retention", "VER-curated-retention-1", "has_version"),
        ("OBJ-lawful-source-retention", "IMP-uv-source-retention", "candidate"),
        ("OBJ-lawful-source-retention", "IMP-curated-artifact-retention", "candidate"),
        ("OBJ-lawful-source-retention", "IMP-upstream-metadata-only", "candidate"),
        ("POL-untrusted-assertions", "CAP-bitemporal-memory", "governs"),
        ("POL-license-bound-payload", "CAP-governed-acquisition", "governs"),
        ("POL-noexec-quarantine", "CAP-security-qualification", "governs"),
        ("POL-captain-containment", "CAP-integrity-monitoring", "governs"),
    ]
    return [("REL-foundation-" + hashlib.sha256("|".join(item).encode()).hexdigest()[:16], *item) for item in raw]


def seed_foundation(store: LibraryStore, context: MutationContext) -> dict[str, Any]:
    entity_results = []
    for entity_id, entity_type, payload in _entities():
        existing = store.entity(entity_id)
        if existing and existing["entity_type"] == entity_type and existing["payload"] == payload:
            entity_results.append({"entity_id": entity_id, "unchanged": True})
            continue
        child = MutationContext.for_payload(context.idempotency_key + ":entity:" + entity_id,
            store.revision, "library:entity:" + entity_id, context.actor, "entity.put", payload)
        entity_results.append(store.put_entity(entity_id, entity_type, payload, child)["data"])
    relation_results = []
    for relation_id, source, target, kind in _relations():
        existing = store.db.execute("SELECT from_id,to_id,relation_type FROM relations WHERE id=?",
                                    (relation_id,)).fetchone()
        if existing and tuple(existing) == (source, target, kind):
            relation_results.append({"relation_id": relation_id, "unchanged": True})
            continue
        payload = {"from": source, "to": target, "type": kind}
        child = MutationContext.for_payload(context.idempotency_key + ":relation:" + relation_id,
            store.revision, "library:relation:" + relation_id, context.actor, "relation.add", payload)
        relation_results.append(store.add_relation(relation_id, source, target, kind, child,
            evidence=["ARC Alexandria foundation seed"], confidence=1.0)["data"])
    bound = []
    rows = store.db.execute("""SELECT s.id,s.implementation_id,s.version_id,a.id artifact_id,j.source_id FROM security_subjects s
      JOIN entities a ON a.entity_type='artifact' AND json_extract(a.payload_json,'$.content_digest')=s.artifact_digest
      JOIN acquisition_jobs j ON j.artifact_id=a.id WHERE j.source_id='SRC-github-uv-releases'
         OR j.source_id LIKE 'SRC-pypi-%' OR j.source_id IN
            ('SRC-onnx-mnist','SRC-python-docs','SRC-unicode-ucd','SRC-mitre-cwe')""").fetchall()
    for row in rows:
        is_uv = row["source_id"] == "SRC-github-uv-releases"
        implementation_id = "IMP-uv-source-retention" if is_uv else "IMP-curated-artifact-retention"
        version_id = "VER-qualification-1" if is_uv else "VER-curated-retention-1"
        if row["implementation_id"] == implementation_id and row["version_id"] == version_id:
            bound.append({"security_id": row["id"], "implementation_id": implementation_id,
                          "version_id": version_id, "unchanged": True})
        else:
            payload = {"security_id": row["id"], "implementation_id": implementation_id,
                       "version_id": version_id}
            child = MutationContext.for_payload(context.idempotency_key + ":bind:" + row["id"], store.revision,
                "library:security:" + row["id"], context.actor, "security.bind", payload)
            bound.append(store.bind_security(row["id"], implementation_id, child, version_id)["data"])
        relation_id = "REL-artifact-" + hashlib.sha256((row["artifact_id"] + row["id"]).encode()).hexdigest()[:16]
        existing_relation = store.db.execute(
            "SELECT from_id,to_id,relation_type FROM relations WHERE id=?", (relation_id,)).fetchone()
        if existing_relation and tuple(existing_relation) == (implementation_id, row["artifact_id"], "retains_artifact"):
            relation_results.append({"relation_id": relation_id, "unchanged": True})
        else:
            relation_payload = {"from": implementation_id, "to": row["artifact_id"], "type": "retains_artifact"}
            relation_child = MutationContext.for_payload(context.idempotency_key + ":relation:" + relation_id,
                store.revision, "library:relation:" + relation_id, context.actor, "relation.add", relation_payload)
            relation_results.append(store.add_relation(relation_id, implementation_id, row["artifact_id"],
                "retains_artifact", relation_child, evidence=[row["id"]], confidence=.9)["data"])
    return {"schema": "arc.foundation-seed/v1", "entities": len(entity_results),
            "relations": len(relation_results), "security_bindings": len(bound),
            "historical_rewrite": False, "results": {"entities": entity_results, "bound": bound}}
