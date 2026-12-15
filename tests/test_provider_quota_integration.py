import tempfile
import time
import unittest
from pathlib import Path

from arc_cli.provider_quota import Allowance, QuotaDenied
from arc_cli.state import StateStore


class StateProviderQuotaIntegrationTests(unittest.TestCase):
    def test_native_state_migration_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'state.sqlite3')
            now = int(time.time())
            policy = Allowance('fixture:shared', now-60, now+600, now-1, now+300,
                               1, 0, True, True, 'sha256:' + 'b'*64)
            store = StateStore(path)
            try:
                ledger = store.provider_quota()
                self.assertIs(ledger.db, store.db)
                self.assertEqual(ledger.reserve(policy, 'native-a')['remaining'], 0)
            finally:
                store.close()
            store = StateStore(path)
            try:
                ledger = store.provider_quota()
                for attempt in ('native-a', 'native-b'):
                    with self.assertRaises(QuotaDenied):
                        ledger.reserve(policy, attempt)
                ledger.record_outcome('native-a', 'unknown')
            finally:
                store.close()


if __name__ == '__main__':
    unittest.main()
