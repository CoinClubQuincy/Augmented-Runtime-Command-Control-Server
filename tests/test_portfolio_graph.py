import tempfile
import unittest
from pathlib import Path
from arc_cli.portfolio_graph import CATALOG, Store


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'demo.sqlite3'
        self.s = Store(self.path); self.addCleanup(lambda: self.s.close())

    def waiting(self, name):
        run = self.s.submit(name)
        for _ in range(4): self.s.tick()
        self.assertEqual('awaiting_approval', self.s.get(run)['status'])
        self.assertIsNone(self.s.get(run)['output'])
        return run

    def test_all_seven_graphs(self):
        for name in CATALOG:
            with self.subTest(name=name):
                run = self.waiting(name)
                self.s.approve(run, self.s.get(run)['plan_hash'])
                for _ in range(3): self.s.tick()
                self.assertEqual('verified', self.s.get(run)['status'])
                self.assertEqual(1, sum(e['node']=='execute' for e in self.s.evidence(run)))

    def _approve_then_modify(self, rehash):
        import json
        from arc_cli.portfolio_graph import canonical, digest
        run = self.waiting('workspace')
        self.s.approve(run, self.s.get(run)['plan_hash'])
        plan = self.s.get(run)['plan']
        plan['objective'] = plan['objective'] + ' (and one more thing)'
        new_hash = digest([run, plan]) if rehash else self.s.get(run)['plan_hash']
        self.s.db.execute('UPDATE runs SET plan=?, plan_hash=? WHERE id=?', (canonical(plan), new_hash, run))
        for _ in range(8): self.s.tick()
        return run

    def test_modified_plan_after_approval_never_executes(self):
        """Approval binds the exact plan: changing it after approval stops the run."""
        run = self._approve_then_modify(rehash=False)
        self.assertEqual('failed', self.s.get(run)['status'])
        self.assertEqual(0, sum(e['node'] == 'execute' for e in self.s.evidence(run)))

    def test_rehashed_modified_plan_invalidates_the_earlier_approval(self):
        """Even with a matching new hash, the old approval no longer covers the changed action."""
        run = self._approve_then_modify(rehash=True)
        self.assertNotEqual('verified', self.s.get(run)['status'])
        self.assertEqual(0, sum(e['node'] == 'execute' for e in self.s.evidence(run)))

    def test_exact_approval_and_replay(self):
        run = self.waiting('workspace')
        with self.assertRaises(ValueError): self.s.approve(run, 'wrong')
        h = self.s.get(run)['plan_hash']; self.s.approve(run, h)
        with self.assertRaises(ValueError): self.s.approve(run, h)
        for _ in range(8): self.s.tick()
        self.assertEqual(1, sum(e['node']=='execute' for e in self.s.evidence(run)))

    def test_reconnect_and_resume(self):
        run = self.waiting('continuity'); self.s.approve(run, self.s.get(run)['plan_hash'])
        self.s.tick(); self.s.close(); self.s = Store(self.path)
        self.s.tick(); self.s.tick()
        self.assertEqual('verified', self.s.get(run)['status'])

    def test_cancel(self):
        run = self.waiting('incident'); self.s.cancel(run)
        self.assertIsNone(self.s.tick()); self.assertIsNone(self.s.get(run)['output'])

    def test_bad_verification(self):
        run = self.waiting('business'); self.s.approve(run, self.s.get(run)['plan_hash']); self.s.tick()
        self.s.db.execute("UPDATE runs SET output='{}' WHERE id=?", (run,))
        self.s.tick(); self.assertEqual('failed', self.s.get(run)['status'])

    def test_drift(self):
        run = self.waiting('workspace'); self.s.approve(run, self.s.get(run)['plan_hash'])
        self.s.db.execute("UPDATE runs SET source='{}' WHERE id=?", (run,))
        self.s.tick(); self.assertEqual('failed', self.s.get(run)['status'])

    def test_event_chain_tamper(self):
        run = self.waiting('workspace')
        self.s.db.execute("UPDATE events SET payload='{}' WHERE run=?", (run,))
        with self.assertRaises(ValueError): self.s.evidence(run)


if __name__ == '__main__': unittest.main()
