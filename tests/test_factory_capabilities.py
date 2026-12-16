"""Factory job capabilities are enforced, scoped, revocable and never self-granted."""
import tempfile
import unittest
from pathlib import Path

from arc_cli.factory import broker
from arc_cli.state import StateStore

COMMAND = {"id": "human:command", "role": "command"}
WORKER = {"id": "worker-1", "role": "worker"}


class CapabilityEnforcementTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = StateStore(str(Path(temp.name) / "state.sqlite3"))
        self.addCleanup(self.store.close)
        self.store.register_agent("worker-1", "worker", [], {"max_jobs": 1})
        self.store.register_agent("worker-2", "worker", [], {"max_jobs": 1})
        self.job = broker(self.store, COMMAND, "job-create", ["repo.task.run", "data-source:x", "revert"])["job"]
        broker(self.store, COMMAND, "job-assign", [self.job["id"], "worker-1"])

    def grant(self, *args):
        return broker(self.store, COMMAND, "capability-grant", list(args))["grant"]

    def start(self, actor=WORKER):
        return broker(self.store, actor, "job-start", [self.job["id"]])

    def test_assigned_agent_without_a_grant_cannot_start(self):
        with self.assertRaisesRegex(PermissionError, "no active capability"):
            self.start()

    def test_scoped_grant_allows_start_and_claim(self):
        self.grant("worker-1", self.job["id"], "job.execute", "repo.task")
        self.assertEqual(self.start()["job"]["state"], "running")
        claimed = broker(self.store, WORKER, "job-claim", [self.job["id"], "done"])
        self.assertEqual(claimed["job"]["state"], "claimed")

    def test_scope_must_cover_the_command(self):
        for scope in ("repo.tas", "library", "repo.task.run.extra", "repo.task.check"):
            grant = self.grant("worker-1", self.job["id"], "job.execute", scope)
            with self.assertRaises(PermissionError, msg=scope):
                self.start()
            self.store.revoke_capability(grant["id"], "test")
        self.grant("worker-1", "*", "job.execute", "repo.task.run")
        self.assertEqual(self.start()["job"]["state"], "running")

    def test_grant_for_another_job_or_agent_does_not_count(self):
        other = broker(self.store, COMMAND, "job-create", ["repo.task.check", "data-source:x", "revert"])["job"]
        self.grant("worker-1", other["id"], "job.execute", "*")
        self.grant("worker-2", self.job["id"], "job.execute", "*")
        with self.assertRaises(PermissionError):
            self.start()

    def test_revoked_grant_stops_the_claim(self):
        grant = self.grant("worker-1", self.job["id"], "job.execute", "*")
        self.start()
        broker(self.store, COMMAND, "capability-revoke", [grant["id"]])
        with self.assertRaisesRegex(PermissionError, "expired or was revoked"):
            broker(self.store, WORKER, "job-claim", [self.job["id"], "done"])

    def test_expired_grant_does_not_count(self):
        grant = self.grant("worker-1", self.job["id"], "job.execute", "*")
        with self.store.db:
            self.store.db.execute("UPDATE factory_capabilities SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?",
                                  (grant["id"],))
        with self.assertRaises(PermissionError):
            self.start()

    def test_no_self_grant_and_scope_validated(self):
        with self.assertRaisesRegex(PermissionError, "itself"):
            broker(self.store, WORKER, "capability-grant", ["worker-1", self.job["id"], "job.execute", "*"])
        with self.assertRaises(ValueError):
            self.grant("worker-1", self.job["id"], "job.execute", "repo task")

    def test_handoff_addressed_to_one_agent(self):
        handoff = broker(self.store, WORKER, "handoff-create", [self.job["id"], "worker-2", "over to you"])["handoff"]
        with self.assertRaises(ValueError):
            broker(self.store, {"id": "worker-3", "role": "worker"}, "handoff-accept", [handoff["id"]])
        accepted = broker(self.store, {"id": "worker-2", "role": "worker"}, "handoff-accept", [handoff["id"]])
        self.assertEqual(accepted["handoff"]["state"], "accepted")


if __name__ == "__main__":
    unittest.main()
