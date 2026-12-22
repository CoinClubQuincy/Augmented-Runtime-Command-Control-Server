import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from netrunner_gateway.jobs import ObservationJobs


class ObservationJobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name) / "jobs"
        self.release = threading.Event()
        self.started = threading.Event()
        self.calls = []
        def executor(capability, session):
            self.calls.append(capability)
            self.started.set()
            if not self.release.wait(3):
                raise ValueError("fixture timed out")
            return {"schema": "arc.result/v1", "ok": True, "command_id": capability, "request_id": "REQ-fixture"}
        self.executor = executor
        self.jobs = ObservationJobs(self.directory, executor, Path("unused"))

    def tearDown(self):
        self.release.set()
        self.jobs.close()
        self.tmp.cleanup()

    def wait_for(self, ident, state):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            result = self.jobs.get(ident)
            if result["state"] == state:
                return result
            time.sleep(0.01)
        self.fail("job did not reach " + state)

    def test_persisted_receipt_and_idempotency(self):
        ident = str(uuid.uuid4())
        self.jobs.submit("system.status", ident)
        self.assertTrue(self.started.wait(2))
        self.jobs.submit("system.status", ident)
        self.release.set()
        result = self.wait_for(ident, "succeeded")
        self.assertEqual(result["result"]["request_id"], "REQ-fixture")
        self.assertEqual(self.calls, ["system.status"])
        self.jobs.close()
        self.jobs = ObservationJobs(self.directory, self.executor, Path("unused"))
        self.assertEqual(self.jobs.get(ident)["state"], "succeeded")

    def test_identifier_is_bound_to_capability(self):
        ident = str(uuid.uuid4())
        self.jobs.submit("system.status", ident)
        with self.assertRaises(ValueError):
            self.jobs.submit("storage.status", ident)

    def test_cancel_queued_not_running(self):
        first, second = str(uuid.uuid4()), str(uuid.uuid4())
        self.jobs.submit("system.status", first)
        self.assertTrue(self.started.wait(2))
        self.jobs.submit("storage.status", second)
        self.assertEqual(self.jobs.cancel(first)["state"], "running")
        self.assertEqual(self.jobs.cancel(second)["state"], "cancelled")
        self.release.set()
        self.wait_for(first, "succeeded")
        self.assertEqual(self.calls, ["system.status"])

    def test_restart_marks_orphaned_job_interrupted(self):
        ident = str(uuid.uuid4())
        with self.jobs.connect() as db:
            db.execute("INSERT INTO jobs(id, capability, state, created, updated, result) VALUES (?, ?, 'running', ?, ?, NULL)",
                       (ident, "system.status", time.time(), time.time()))
        self.jobs.close()
        self.jobs = ObservationJobs(self.directory, self.executor, Path("unused"))
        self.assertEqual(self.jobs.get(ident)["state"], "interrupted")
        self.assertEqual(self.calls, [])

    def test_recent_lists_metadata_not_result(self):
        ident = str(uuid.uuid4())
        self.jobs.submit("system.status", ident)
        self.release.set()
        self.wait_for(ident, "succeeded")
        rows = self.jobs.recent()
        self.assertEqual(rows[0]["id"], ident)
        self.assertEqual(rows[0]["state"], "succeeded")
        self.assertNotIn("result", rows[0])

    def test_event_feed_persists_and_resumes(self):
        ident = str(uuid.uuid4())
        self.jobs.submit("system.status", ident)
        self.assertTrue(self.started.wait(2))
        first = self.jobs.events(0)
        self.assertEqual([r["state"] for r in first["events"]], ["queued", "running"])
        self.release.set()
        self.wait_for(ident, "succeeded")
        second = self.jobs.events(first["next_cursor"])
        self.assertEqual([r["state"] for r in second["events"]], ["succeeded"])
        self.assertNotIn("result", second["events"][0])
        self.jobs.close()
        self.jobs = ObservationJobs(self.directory, self.executor, Path("unused"))
        self.assertEqual(self.jobs.events(0)["feed_id"], first["feed_id"])
        self.assertEqual(self.jobs.events(second["next_cursor"])["events"], [])

    def test_event_cursor_reset_and_validation(self):
        self.assertTrue(self.jobs.events(999)["reset"])
        self.assertEqual(self.jobs.events(999)["next_cursor"], 0)
        for invalid in (-1, True, 2**63):
            with self.assertRaises(ValueError):
                self.jobs.events(invalid)

    def test_receipt_mismatch_fails(self):
        self.jobs.close()
        self.jobs = ObservationJobs(self.directory, lambda *_: {"schema": "arc.result/v1", "ok": True,
                                    "command_id": "wrong", "request_id": "REQ-fixture"}, Path("unused"))
        ident = str(uuid.uuid4())
        self.jobs.submit("system.status", ident)
        result = self.wait_for(ident, "failed")
        self.assertEqual("ValueError", result["result"]["error"])
        self.assertEqual("ValueError", result["last_error"])


if __name__ == "__main__":
    unittest.main()
