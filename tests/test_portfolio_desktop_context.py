import unittest
from arc_cli.portfolio_desktop_context import current_selection, approval_review, objective_projection, receipt_projection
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


if __name__ == '__main__':
    unittest.main()
