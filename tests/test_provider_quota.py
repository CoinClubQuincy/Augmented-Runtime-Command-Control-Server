import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from arc_cli.provider_quota import Allowance, FreeQuotaLedger, QuotaDenied, install_quota_schema


class ProviderQuotaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'state.sqlite3'
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        install_quota_schema(self.db)
        self.now = 100
        self.ledger = FreeQuotaLedger(self.db, clock=lambda: self.now)
        self.policy = Allowance('provider:shared', 0, 200, 90, 150, 2, 0, True, True, 'sha256:' + 'a'*64)

    def test_quota_and_failed_attempt_remains_consumed(self):
        self.assertEqual(self.ledger.reserve(self.policy, 'a')['remaining'], 1)
        self.ledger.record_outcome('a', 'failed')
        self.assertEqual(self.ledger.reserve(self.policy, 'b')['remaining'], 0)
        with self.assertRaises(QuotaDenied):
            self.ledger.reserve(self.policy, 'c')

    def test_unknown_or_paid_denied(self):
        for changes in ({'max_charge_microusd': None}, {'max_charge_microusd': 1},
                        {'max_charge_microusd': False}, {'paid_fallback_disabled': False},
                        {'use_permitted': False}, {'evidence_digest': ''}, {'cap': True}):
            with self.assertRaises(QuotaDenied):
                self.ledger.reserve(replace(self.policy, **changes), 'attempt')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM provider_quota_attempts').fetchone()[0], 0)

    def test_expired_or_future_verification_denied(self):
        for p in (replace(self.policy, verified_until=100), replace(self.policy, verified_at=101)):
            with self.assertRaises(QuotaDenied):
                self.ledger.reserve(p, 'a')

    def test_duplicate_does_not_authorize_again(self):
        self.ledger.reserve(self.policy, 'a')
        with self.assertRaises(QuotaDenied):
            self.ledger.reserve(self.policy, 'a')

    def test_same_scope_cannot_increase_cap_or_overlap_windows(self):
        self.ledger.reserve(self.policy, 'a')
        with self.assertRaises(QuotaDenied):
            self.ledger.reserve(replace(self.policy, start=1), 'b')
        self.assertEqual(self.ledger.reserve(replace(self.policy, cap=50), 'b')['remaining'], 0)

    def test_denied_tightened_cap_is_persisted(self):
        self.ledger.reserve(self.policy, 'a')
        with self.assertRaises(QuotaDenied):
            self.ledger.reserve(replace(self.policy, cap=1), 'b')
        with self.assertRaises(QuotaDenied):
            self.ledger.reserve(self.policy, 'c')

    def test_reset_uses_verified_nonoverlapping_window(self):
        self.ledger.reserve(self.policy, 'a')
        self.now = 220
        new = replace(self.policy, start=200, end=400, verified_at=210, verified_until=300)
        self.assertEqual(self.ledger.reserve(new, 'b')['remaining'], 1)

    def test_outcome_is_idempotent_but_conflict_denied(self):
        self.ledger.reserve(self.policy, 'a')
        self.ledger.record_outcome('a', 'unknown')
        self.ledger.record_outcome('a', 'unknown')
        with self.assertRaises(QuotaDenied):
            self.ledger.record_outcome('a', 'success')

    def test_concurrent_workers_share_one_budget(self):
        def attempt(i):
            db = sqlite3.connect(self.path, timeout=10)
            try:
                ledger = FreeQuotaLedger(db, clock=lambda: 100)
                ledger.reserve(self.policy, 'attempt-' + str(i))
                return True
            except QuotaDenied:
                return False
            finally:
                db.close()
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(10))), 2)

    def test_open_transaction_refused_without_rollback(self):
        self.db.execute('BEGIN')
        with self.assertRaises(QuotaDenied):
            self.ledger.reserve(self.policy, 'a')
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()


if __name__ == '__main__':
    unittest.main()
