import unittest
from arc_cli.portfolio_desktop_context import current_selection, approval_review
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


if __name__ == '__main__':
    unittest.main()
