import unittest
from arc_cli.portfolio_desktop_context import current_selection, approval_review, objective_projection, receipt_projection, runtime_health, checked_fixture_action
from arc_cli.portfolio_graph import graph, digest


class DesktopContextTests(unittest.TestCase):
    def record(self):
        plan = graph('continuity')
        return {'id': 'fixture-run', 'status': 'awaiting_approval', 'plan': plan,
                'plan_hash': digest(['fixture-run', plan]), 'approval': None}

    def test_old_connection_cannot_supply_context(self):
        self.assertIsNone(current_selection(object(), object(), 'fixture-run', 'fixture-run', self.record()))

    def test_old_selection_cannot_supply_context(self):
        client = object()
        self.assertIsNone(current_selection(client, client, 'fixture-run', 'other', self.record()))
        self.assertIsNone(current_selection(client, client, 'other', 'other', self.record()))

    def test_current_selection_preserves_identity(self):
        client, row = object(), self.record()
        self.assertIs(current_selection(client, client, row['id'], row['id'], row), row)

    def test_review_contains_exact_plan_and_hash(self):
        row = self.record()
        review = approval_review(row)
        self.assertEqual(review['run'], row['id'])
        self.assertEqual(review['plan_hash'], row['plan_hash'])
        self.assertIn(row['plan_hash'], review['display'])
        self.assertIn('approval_required', review['display'])
        self.assertIn('fixture-only', review['display'])

    def test_modified_plan_refuses(self):
        row = self.record()
        row['plan']['objective'] = 'modified'
        with self.assertRaises(ValueError):
            approval_review(row)

    def test_non_fixture_or_already_approved_refuses(self):
        row = self.record()
        row['plan']['profile'] = 'native'
        row['plan_hash'] = digest([row['id'], row['plan']])
        with self.assertRaises(ValueError):
            approval_review(row)
        row = self.record()
        row['approval'] = row['plan_hash']
        with self.assertRaises(ValueError):
            approval_review(row)

    def test_nonwaiting_and_missing_refuse(self):
        row = self.record()
        row['status'] = 'verified'
        for value in (None, row):
            with self.assertRaises(ValueError):
                approval_review(value)


class DesktopProjectionTests(unittest.TestCase):
    def record(self, status='awaiting_approval', cursor=3):
        plan = graph('continuity')
        return {'id': 'fixture-run', 'name': 'continuity', 'status': status,
                'cursor': cursor, 'plan': plan, 'plan_hash': digest(['fixture-run', plan])}

    def test_waiting_plan_maps_actual_checkpoint(self):
        projection = objective_projection(self.record())
        self.assertEqual(projection['total'], 6)
        self.assertEqual(projection['rows'][3], ('execute', 'plan', 'awaiting approval'))

    def test_completed_checkpoint_is_not_labelled_verified(self):
        result = objective_projection(self.record('verified', 6))
        self.assertEqual(result['status'], 'verified')
        self.assertTrue(all(row[2] == 'checkpoint passed' for row in result['rows']))

    def test_invalid_or_modified_plan_refuses(self):
        row = self.record()
        row['plan']['objective'] = 'changed'
        for value in (row, self.record('verified', 2), self.record('queued', True),
                      self.record('awaiting_approval', 0)):
            with self.assertRaises(ValueError):
                objective_projection(value)

    def test_cancelled_pending_nodes_are_not_confirmed(self):
        result = objective_projection(self.record('cancelled', 2))
        self.assertEqual(result['rows'][2][2], 'not confirmed')

    def test_receipts_bound_to_run_and_previous_hash(self):
        run = 'fixture-run'
        first = {'node': 'submitted', 'payload': {'fixture': True}, 'previous': None}
        first['hash'] = digest([run, first['node'], first['payload'], None])
        second = {'node': 'observe', 'payload': {}, 'previous': first['hash']}
        second['hash'] = digest([run, second['node'], second['payload'], first['hash']])
        self.assertEqual(len(receipt_projection(run, [first, second])), 2)
        for identity, events in [('other', [first, second]), (run, [second]),
                                 (run, [first, {**second, 'payload': {'changed': True}}])]:
            with self.assertRaises(ValueError):
                receipt_projection(identity, events)


class FixtureActionTests(unittest.TestCase):
    class Client:
        def __init__(self, role='operator', worker='running'):
            self.report = {'profile': 'fixture-only', 'role': role, 'worker': worker}
            plan = graph('continuity')
            self.record = {'id': 'fixture-run', 'name': 'continuity', 'plan': plan,
                           'plan_hash': digest(['fixture-run', plan]), 'approval': None,
                           'cursor': 3, 'status': 'awaiting_approval'}
            self.calls = []
        def health(self): return self.report
        def show(self, run): return self.record
        def approve(self, run, plan_hash): self.calls.append(('approve', run, plan_hash))
        def cancel(self, run): self.calls.append(('cancel', run))
        def submit(self, name): self.calls.append(('submit', name))
        def call(self, path, data): self.calls.append((path, data))

    def test_unknown_profile_or_role_refused(self):
        for report in (None, {'profile': 'native'}, {'profile': 'fixture-only', 'role': 'root', 'worker': 'running'}):
            with self.assertRaises(ValueError):
                runtime_health(report)

    def test_unhealthy_worker_blocks_commands(self):
        client = self.Client(worker='failed')
        with self.assertRaises(ValueError):
            checked_fixture_action(client, 'submit', name='continuity')
        self.assertEqual(client.calls, [])

    def test_client_cannot_approve_cancel_or_stop(self):
        client = self.Client(role='client')
        for operation in ('approve', 'cancel', 'shutdown'):
            with self.assertRaises(ValueError):
                checked_fixture_action(client, operation, run='fixture-run')
        self.assertEqual(client.calls, [])
        checked_fixture_action(client, 'submit', name='continuity')
        self.assertEqual(client.calls, [('submit', 'continuity')])

    def test_approval_rechecks_exact_current_plan(self):
        client = self.Client()
        with self.assertRaises(ValueError):
            checked_fixture_action(client, 'approve', run='fixture-run', plan_hash='old')
        self.assertEqual(client.calls, [])
        checked_fixture_action(client, 'approve', run='fixture-run', plan_hash=client.record['plan_hash'])
        self.assertEqual(len(client.calls), 1)

    def test_terminal_and_wrong_identity_cancel_refused(self):
        client = self.Client()
        with self.assertRaises(ValueError):
            checked_fixture_action(client, 'cancel', run='different')
        client.record['status'] = 'verified'
        client.record['cursor'] = 6
        with self.assertRaises(ValueError):
            checked_fixture_action(client, 'cancel', run='fixture-run')
        self.assertEqual(client.calls, [])

    def test_failed_dispatch_not_retried(self):
        client = self.Client()
        def fail(name):
            client.calls.append(name)
            raise OSError('fixture uncertain')
        client.submit = fail
        with self.assertRaises(OSError):
            checked_fixture_action(client, 'submit', name='continuity')
        self.assertEqual(client.calls, ['continuity'])


if __name__ == '__main__':
    unittest.main()
