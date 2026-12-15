"""Synthetic worker-state regressions; no external services or real agents."""
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from arc_cli.state import StateStore


class WorkerStateIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "state.sqlite3")
        self.store = StateStore(self.path)
        self.addCleanup(self.store.close)
        for name in ("worker-a", "worker-b"):
            self.store.register_agent(name, "fixture", [], {"max_jobs": 1})

    def job(self, name):
        return self.store.create_job(name, "fixture", {}, "verify", "rollback")["id"]

    def test_heartbeat_does_not_reactivate_revoked_worker(self):
        self.store.set_agent_state("worker-a", "revoked")
        with self.assertRaises(ValueError):
            self.store.heartbeat_agent("worker-a", "fixture")
        self.assertEqual(self.store.agent("worker-a")["state"], "revoked")

    def test_draining_heartbeat_preserves_drain(self):
        self.store.set_agent_state("worker-a", "draining")
        self.assertEqual(self.store.heartbeat_agent("worker-a")["state"], "draining")
        with self.assertRaises(ValueError):
            self.store.assign_job(self.job("fixture.one"), "worker-a")

    def test_addressed_handoff_is_not_claimable_by_other_worker(self):
        h = self.store.create_handoff("", "fixture", "worker-a", {})
        with self.assertRaises(ValueError):
            self.store.accept_handoff(h["id"], "worker-b")
        self.assertEqual(self.store.handoff(h["id"])["state"], "offered")
        self.assertEqual(self.store.accept_handoff(h["id"], "worker-a")["state"], "accepted")

    def test_expired_handoff_is_not_claimable(self):
        h = self.store.create_handoff("", "fixture", "worker-a", {}, minutes=-1)
        with self.assertRaises(ValueError):
            self.store.accept_handoff(h["id"], "worker-a")

    def test_unaddressed_handoff_requires_active_worker(self):
        h = self.store.create_handoff("", "fixture", "", {})
        with self.assertRaises(ValueError):
            self.store.accept_handoff(h["id"], "unknown")
        self.store.set_agent_state("worker-a", "revoked")
        with self.assertRaises(ValueError):
            self.store.accept_handoff(h["id"], "worker-a")
        self.assertEqual(self.store.accept_handoff(h["id"], "worker-b")["to_agent"], "worker-b")

    def test_parallel_assignments_respect_single_worker_budget(self):
        ids = [self.job("fixture.one"), self.job("fixture.two")]
        barrier = threading.Barrier(2)

        def assign(job_id):
            other = StateStore(self.path)
            try:
                barrier.wait(timeout=5)
                try:
                    other.assign_job(job_id, "worker-a")
                    return True
                except ValueError:
                    return False
            finally:
                other.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(assign, ids))
        self.assertEqual(result.count(True), 1)
        self.assertEqual(sorted(self.store.job(i)["state"] for i in ids), ["assigned", "queued"])

    def test_transition_and_audit_event_commit_together(self):
        job = self.job("fixture.one")
        self.store.assign_job(job, "worker-a")
        self.store.transition_job(job, {"assigned"}, "running", "worker-a")
        self.assertEqual(self.store.job(job)["state"], "running")
        event = self.store.events()[0]
        self.assertEqual(event["kind"], "job.transition")
        self.assertEqual(event["payload"]["job_id"], job)
        self.assertEqual(event["payload"]["to"], "running")


if __name__ == "__main__":
    unittest.main()
