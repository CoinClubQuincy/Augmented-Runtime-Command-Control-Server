import sqlite3
import unittest
from dataclasses import replace

from arc_cli.free_people import (
    ADVERTISED_FREE_ROUTES, ROLE_SEARCH, ProfessionalObservation, RoleSearch,
    admit_role_search, canonical_profile, qualify_locally, quota_scope,
)
from arc_cli.provider_quota import Allowance, FreeQuotaLedger, QuotaDenied, install_quota_schema


class FreePeopleTests(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        install_quota_schema(db)
        self.ledger = FreeQuotaLedger(db, clock=lambda: 1000)
        self.policy = Allowance(quota_scope("fixture", ROLE_SEARCH), 0, 86400,
                                900, 1100, 99, 0, True, True, "sha256:" + "a" * 64)
        self.search = RoleSearch("Example Company", "Example Role", 3)

    def admit(self, attempt="fixture-a", policy=None, workspace="fixture", search=None):
        return admit_role_search(self.ledger, workspace_id=workspace,
                                 allowance=policy or self.policy, attempt_id=attempt,
                                 search=search or self.search)

    def test_exact_free_envelope(self):
        result = self.admit()
        self.assertEqual(result["provider"], "sft")
        self.assertEqual(result["endpoint"], ROLE_SEARCH)
        self.assertEqual(result["input"], {"company": "Example Company", "title": "Example Role", "limit": 3})
        self.assertEqual(result["admission"]["remaining"], 29)
        self.assertFalse(result["paid_fallback"])
        self.assertFalse(result["automatic_retry"])
        self.assertEqual(result["state"], "reserved_not_executed")

    def test_workspace_and_route_scopes(self):
        self.assertEqual(len({quota_scope("fixture", route) for route in ADVERTISED_FREE_ROUTES}), 4)
        with self.assertRaises(QuotaDenied):
            self.admit(workspace="other")
        with self.assertRaises(QuotaDenied):
            quota_scope("fixture", "/paid/people/search")

    def test_cap_is_clamped_and_attempts_not_refunded(self):
        for i in range(30):
            attempt = f"fixture-{i}"
            self.admit(attempt)
            self.ledger.record_outcome(attempt, "unknown")
        with self.assertRaises(QuotaDenied):
            self.admit("extra")
        with self.assertRaises(QuotaDenied):
            self.admit("fixture-0")

    def test_unverified_entitlement_refused(self):
        for policy in (replace(self.policy, max_charge_microusd=None),
                       replace(self.policy, paid_fallback_disabled=False),
                       replace(self.policy, use_permitted=False),
                       replace(self.policy, verified_until=999),
                       replace(self.policy, end=86401)):
            with self.subTest(policy=policy), self.assertRaises(QuotaDenied):
                self.admit(policy=policy)

    def test_invalid_input_does_not_consume_quota(self):
        with self.assertRaises(ValueError):
            self.admit(search=RoleSearch("Example Company", "", 3))
        with self.assertRaises(ValueError):
            self.admit(search=RoleSearch("Example Company", "Example Role", 21))
        self.assertEqual(self.admit()["admission"]["remaining"], 29)

    def obs(self, slug="fixture-a", company="Example Company", title="Example Role", evidence="b"):
        return ProfessionalObservation("https://www.linkedin.com/in/" + slug, company, title,
                                       "sha256:" + evidence * 64)

    def test_local_review_deduplicates_and_preserves_conflicts(self):
        result = qualify_locally(self.search, [
            self.obs(), self.obs(title="Different Role", evidence="c"), self.obs("fixture-b"),
        ])
        self.assertEqual(result["observed_profiles"], 2)
        self.assertEqual(result["reviews"][0]["status"], "conflicting_observations")
        self.assertEqual(result["reviews"][1]["status"], "candidate_review")
        self.assertFalse(result["reviews"][1]["verified_employment"])
        self.assertFalse(result["reviews"][1]["outreach_authorized"])
        self.assertFalse(result["coverage_complete"])

    def test_same_named_company_not_inferred(self):
        result = qualify_locally(self.search, [self.obs(company="Example Company Group")])
        self.assertEqual(result["reviews"][0]["status"], "criteria_mismatch")

    def test_profile_url_and_evidence_are_required(self):
        self.assertEqual(canonical_profile("https://linkedin.com/in/fixture-a/"),
                         "https://www.linkedin.com/in/fixture-a")
        for url in ("https://www.linkedin.com.evil.invalid/in/a",
                    "https://www.linkedin.com/company/a", "https://www.linkedin.com/in/a?x=1"):
            with self.assertRaises(ValueError):
                canonical_profile(url)
        with self.assertRaises(ValueError):
            qualify_locally(self.search, [replace(self.obs(), evidence_digest="unknown")])

    def test_response_budget(self):
        with self.assertRaises(ValueError):
            qualify_locally(self.search, [self.obs()] * 4)


if __name__ == "__main__":
    unittest.main()
