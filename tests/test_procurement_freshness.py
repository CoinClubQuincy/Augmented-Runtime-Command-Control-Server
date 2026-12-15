import tempfile
import unittest
from pathlib import Path

from arc_cli.procurement import ProcurementStore

START = '2026-12-01T00:00:00Z'
SECOND = '2026-12-02T00:00:00Z'
THIRD = '2026-12-03T00:00:00Z'
WEEK = '2026-12-08T00:00:00Z'
URL = 'https://example.invalid/source'


def record(key, fields=None):
    return dict(external_id=key, title='Synthetic opportunity', source_url=URL+'/'+key,
                deadline='2027-01-01T00:00:00Z', requirements_complete=True,
                requirements=[], fields=fields or [])


class ProcurementFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/'procurement.db'
        self.store = ProcurementStore(self.path)
        self.addCleanup(lambda: self.store.close())

    def ingest(self, when, *records, coverage='partial'):
        self.store.ingest('synthetic', URL, list(records), when, coverage=coverage)

    def report(self, when, **kwargs):
        return self.store.run('tenant', as_of=when, **kwargs)

    def apps(self, when, **kwargs):
        return {x['external_id']: x for x in self.report(when, **kwargs)['applications']}

    def test_record_expires_at_threshold(self):
        self.ingest(START, record('a'))
        self.assertEqual(self.apps(THIRD)['a']['state'], 'prepared')
        result = self.apps(WEEK)['a']
        self.assertEqual(result['state'], 'needs_review')
        self.assertIn('opportunity_observation_expired', [x['key'] for x in result['blockers']])

    def test_partial_scan_does_not_refresh_unobserved_record(self):
        self.ingest(START, record('a'), record('b'))
        self.ingest(WEEK, record('b'))
        apps = self.apps(WEEK)
        self.assertEqual(apps['a']['state'], 'needs_review')
        self.assertEqual(apps['b']['state'], 'prepared')

    def test_complete_omission_is_review_not_closure_or_deletion(self):
        self.ingest(START, record('a'), record('b'))
        self.ingest(SECOND, record('b'), coverage='complete')
        apps = self.apps(SECOND)
        self.assertEqual(set(apps), {'a','b'})
        self.assertEqual(apps['a']['state'], 'needs_review')
        self.assertIn('not_observed_in_complete_scan', [x['key'] for x in apps['a']['blockers']])
        self.assertEqual(apps['b']['state'], 'prepared')

    def test_complete_omission_survives_partial_scan_and_restart(self):
        self.ingest(START, record('a'), record('b'))
        self.ingest(SECOND, record('b'), coverage='complete')
        self.ingest(THIRD, record('b'))
        self.store.close()
        self.store = ProcurementStore(self.path)
        self.assertEqual(self.apps(THIRD)['a']['state'], 'needs_review')

    def test_reobservation_restores_freshness_and_changes_fingerprint(self):
        self.ingest(START, record('a'))
        original = self.apps(START)['a']
        self.ingest(SECOND, coverage='complete')
        self.ingest(THIRD, record('a'))
        updated = self.apps(THIRD)['a']
        self.assertEqual(updated['state'], 'prepared')
        self.assertEqual(updated['revision'], original['revision'])
        self.assertNotEqual(updated['fingerprint'], original['fingerprint'])

    def test_future_observation_blocks_preparation(self):
        self.ingest(SECOND, record('a'))
        result = self.apps(START)['a']
        self.assertEqual(result['state'], 'needs_review')
        self.assertIn('observation_after_evaluation', [x['key'] for x in result['blockers']])

    def test_later_source_scan_blocks_backdated_evaluation(self):
        self.ingest(START, record('a'))
        self.ingest(SECOND, record('b'))
        self.assertEqual(self.apps(START)['a']['state'], 'needs_review')

    def test_stale_opportunity_does_not_request_founder_signature(self):
        self.ingest(START, record('a', [dict(id='f1', key='signature', evidence='synthetic', founder_only=True)]))
        self.assertTrue(self.report(START)['founder_queue'])
        self.assertEqual(self.report(WEEK)['founder_queue'], [])

    def test_invalid_freshness_policy(self):
        for limit in (0, 366, True, 1.5):
            with self.assertRaises(ValueError):
                self.report(START, max_observation_age_days=limit)
        self.ingest(START, record('a'))
        self.assertEqual(self.apps(SECOND, max_observation_age_days=1)['a']['state'], 'needs_review')

    def test_migrate_latest_complete_observation(self):
        self.ingest(START, record('a'), record('b'))
        self.ingest(SECOND, record('b'), coverage='complete')
        self.store.db.execute('DROP TABLE procurement_complete_observations')
        self.store.close()
        self.store = ProcurementStore(self.path)
        self.assertEqual(self.apps(SECOND)['a']['state'], 'needs_review')


if __name__ == '__main__':
    unittest.main()
