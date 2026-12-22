"""Fail-closed evaluator for the H-1 standing release policy.

This module does not activate H-1 and does not deploy anything.  It gives the
release lane one deterministic policy evaluator to call after Software
Operations installs the policy file.  Activation remains a separate founder
action bound to the policy digest.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any


SCHEMA = "arc.release-policy/v1"
POLICY_ID = "H-1"
DEFAULT_PATH = Path("ops/standing/H-1.json")
REQUIRED_RELEASE_FIELDS = (
    "commit_on_master", "checkout_clean", "review_passed", "tests_passed",
    "ci_clean", "dry_run_planned", "dry_run_baseline_matches",
    "affected_component_only", "rollback_verified", "deploy_lock_free",
    "disk_headroom_ok",
)


class ReleasePolicyError(ValueError):
    """The policy is malformed, inactive, expired, or the release is unsafe."""


def _canonical(policy: dict[str, Any]) -> bytes:
    body = {key: value for key, value in policy.items() if key != "sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def policy_digest(policy: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(_canonical(policy)).hexdigest()


def load_policy(path: str | Path = DEFAULT_PATH) -> dict[str, Any]:
    target = Path(path)
    try:
        policy = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleasePolicyError(f"H-1 policy unavailable: {target}") from exc
    if not isinstance(policy, dict) or policy.get("schema") != SCHEMA or policy.get("id") != POLICY_ID:
        raise ReleasePolicyError("invalid H-1 policy schema or identity")
    expected = policy_digest(policy)
    if policy.get("sha256") != expected:
        raise ReleasePolicyError("H-1 policy digest mismatch")
    if policy.get("status") not in {"inactive", "active", "revoked"}:
        raise ReleasePolicyError("invalid H-1 status")
    if not isinstance(policy.get("exclusions"), list) or not isinstance(policy.get("known_stale_checks"), list):
        raise ReleasePolicyError("H-1 policy lists are malformed")
    return policy


def activation_sentence(policy: dict[str, Any], path: str | Path = DEFAULT_PATH) -> str:
    digest = policy_digest(policy)
    return f"Approve H-1 per {Path(path).as_posix()} {digest}."


def _expiry(policy: dict[str, Any], now: dt.datetime) -> bool:
    try:
        expiry = dt.datetime.fromisoformat(policy["expires_at"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError) as exc:
        raise ReleasePolicyError("H-1 expiry is malformed") from exc
    return expiry > now


def check_release(policy: dict[str, Any], candidate: dict[str, Any], *, now: dt.datetime | None = None) -> dict[str, Any]:
    """Evaluate one candidate without performing a merge, deploy, or rollback."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if policy.get("status") != "active":
        raise ReleasePolicyError("H-1 is not active")
    if not _expiry(policy, now):
        raise ReleasePolicyError("H-1 is expired")
    if candidate.get("revoked"):
        raise ReleasePolicyError("H-1 release lane is revoked")
    if candidate.get("component") in set(policy["exclusions"]):
        raise ReleasePolicyError("candidate component is founder-reserved")
    missing = [field for field in REQUIRED_RELEASE_FIELDS if candidate.get(field) is not True]
    if missing:
        raise ReleasePolicyError("release preconditions failed: " + ", ".join(missing))

    stale = {row.get("id"): row for row in policy["known_stale_checks"]}
    failures = set(candidate.get("ci_failed_checks", []))
    unknown = failures - set(stale)
    if unknown:
        raise ReleasePolicyError("CI has non-exempt failures: " + ", ".join(sorted(unknown)))
    for check_id in failures:
        row = stale[check_id]
        if not row.get("owner") or not row.get("reason"):
            raise ReleasePolicyError(f"known-stale check is missing owner/reason: {check_id}")
        try:
            expiry = dt.date.fromisoformat(row["expires_on"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ReleasePolicyError(f"known-stale check has malformed expiry: {check_id}") from exc
        if expiry < now.date():
            raise ReleasePolicyError(f"known-stale check is expired: {check_id}")
    return {"allowed": True, "policy": POLICY_ID, "policy_sha256": policy_digest(policy),
            "commit": candidate.get("commit"), "component": candidate.get("component"),
            "exempted_checks": sorted(failures)}
