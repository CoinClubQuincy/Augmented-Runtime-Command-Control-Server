"""Offline admission boundary for Monid's advertised free people routes.

Only the documented SFT role-search request is constructed here. Other
advertised routes remain catalog candidates, not callable contracts. No
credentials, network transport, billing or contact acquisition occurs here.
An authorized runtime must independently verify actual workspace entitlements,
route schema, provider-side spending restrictions and shared reset windows.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from .provider_quota import Allowance, FreeQuotaLedger, QuotaDenied

PROVIDER = "sft"
ROLE_SEARCH = "/free/linkedin/search"
ADVERTISED_FREE_ROUTES = (
    "/free/people/search-by-description",
    ROLE_SEARCH,
    "/free/linkedin/enrich",
    "/free/people/enrich",
)
ADVERTISED_DAILY_CAP = 30
# Local conservative request bound, not a claim about provider maximum.
LOCAL_RESULT_CAP = 20
_WORKSPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_SLUG = re.compile(r"[A-Za-z0-9_-]{1,200}\Z")


def _text(value: str, field: str, limit: int = 160) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid {field}")
    value = " ".join(value.split())
    if not value or len(value) > limit:
        raise ValueError(f"invalid {field}")
    return value


def quota_scope(workspace_id: str, route: str) -> str:
    """One scope for the actual workspace allowance, never per worker/key."""
    if not isinstance(workspace_id, str) or not _WORKSPACE.fullmatch(workspace_id):
        raise QuotaDenied("canonical workspace identity required")
    if route not in ADVERTISED_FREE_ROUTES:
        raise QuotaDenied("route not on published free list")
    digest = hashlib.sha256((workspace_id + "\0" + route).encode()).hexdigest()
    return "monid:free-people:" + digest


@dataclass(frozen=True)
class RoleSearch:
    company: str
    title: str
    limit: int = 10

    def payload(self) -> dict:
        if type(self.limit) is not int or not 1 <= self.limit <= LOCAL_RESULT_CAP:
            raise ValueError("search limit outside local bounds")
        return {
            "company": _text(self.company, "company"),
            "title": _text(self.title, "title"),
            "limit": self.limit,
        }


def admit_role_search(ledger: FreeQuotaLedger, *, workspace_id: str,
                      allowance: Allowance, attempt_id: str,
                      search: RoleSearch) -> dict:
    """Reserve a single attempt and return a bounded execution envelope.

    This is not an execution receipt. The trusted entitlement source must
    bind evidence_digest to the exact workspace and endpoint, zero charge,
    current reset boundaries, and provider-side disabled paid fallback.
    No implicit provider selection, paid alternatives or retry is offered.
    """
    payload = search.payload()
    scope = quota_scope(workspace_id, ROLE_SEARCH)
    if allowance.scope != scope:
        raise QuotaDenied("allowance belongs to another workspace or endpoint")
    if type(allowance.start) is not int or type(allowance.end) is not int:
        raise QuotaDenied("unverified reset window")
    if not 0 < allowance.end - allowance.start <= 86400:
        raise QuotaDenied("free daily window is not bounded")
    if type(allowance.cap) is not int:
        raise QuotaDenied("unverified cap")
    bounded = replace(allowance, cap=min(allowance.cap, ADVERTISED_DAILY_CAP))
    receipt = ledger.reserve(bounded, attempt_id)
    return {
        "provider": PROVIDER,
        "endpoint": ROLE_SEARCH,
        "input": payload,
        "admission": receipt,
        "paid_fallback": False,
        "automatic_retry": False,
        "state": "reserved_not_executed",
    }


def canonical_profile(url: str) -> str:
    """Normalize a professional profile identity; no name-based merging."""
    if not isinstance(url, str):
        raise ValueError("invalid profile link")
    u = urlsplit(url.strip())
    if (u.scheme != "https" or u.netloc not in ("linkedin.com", "www.linkedin.com")
            or u.query or u.fragment):
        raise ValueError("unsupported profile link")
    parts = u.path.strip("/").split("/")
    if len(parts) != 2 or parts[0] != "in" or not _SLUG.fullmatch(parts[1]):
        raise ValueError("unsupported profile identity")
    return "https://www.linkedin.com/in/" + parts[1]


@dataclass(frozen=True)
class ProfessionalObservation:
    """Normalized, reviewed observation, not an asserted provider wire schema."""
    profile_url: str
    company: str
    title: str
    evidence_digest: str

    def normalized(self) -> ProfessionalObservation:
        if not isinstance(self.evidence_digest, str) or not re.fullmatch(
                r"sha256:[0-9a-f]{64}", self.evidence_digest):
            raise ValueError("missing observation evidence")
        return replace(self, profile_url=canonical_profile(self.profile_url),
                       company=_text(self.company, "company"),
                       title=_text(self.title, "title"))


def qualify_locally(search: RoleSearch, observations: list[ProfessionalObservation]) -> dict:
    """Deterministic exact-match review queue; no paid scoring or outreach."""
    criteria = search.payload()
    if not isinstance(observations, list) or len(observations) > criteria["limit"]:
        raise ValueError("observations exceed reviewed search envelope")
    grouped: dict[str, list[ProfessionalObservation]] = {}
    for observation in observations:
        row = observation.normalized()
        grouped.setdefault(row.profile_url, []).append(row)
    reviews = []
    for url in sorted(grouped):
        rows = grouped[url]
        roles = {(row.company.casefold(), row.title.casefold()) for row in rows}
        match = (criteria["company"].casefold(), criteria["title"].casefold())
        status = ("conflicting_observations" if len(roles) != 1 else
                  "candidate_review" if match in roles else "criteria_mismatch")
        reviews.append({
            "profile_url": url,
            "status": status,
            "observations": [{"company": row.company, "title": row.title,
                              "evidence_digest": row.evidence_digest} for row in rows],
            "verified_employment": False,
            "outreach_authorized": False,
        })
    return {"observed_profiles": len(reviews), "reviews": reviews,
            "coverage_complete": False, "scoring_cost_microusd": 0}
