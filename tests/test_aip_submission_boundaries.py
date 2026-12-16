"""Native AIP transaction and authority regression tests (fixture profile only)."""
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from arc_cli.aip_server import AIPStore, Refusal


def request():
    return {"client_request_id": "synthetic-request", "title": "Synthetic fixture",
            "intent": "Run the deterministic engineering fixture.",
            "acceptance": [{"id": "fixed", "description": "Fixture check passes",
                            "check": {"kind": "capability", "capability": "fixture.engineering"}}],
            "authority": {"max_effect": "record"}}


class AIPSubmissionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "fixture.db"
        self.store = AIPStore(self.path)
        self.addCleanup(self.store.close)

    def count(self, table):
        return self.store.db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]

    def test_concurrent_replay_creates_one_objective_and_one_run(self):
        req = request()

        def call(_):
            other = AIPStore(self.path)
            try:
                return other.submit(req, "fixture-client")
            finally:
                other.close()

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(call, range(12)))
        self.assertEqual(sorted(status for status, _ in results), [200]*11 + [201])
        self.assertEqual(len({obj["id"] for _, obj in results}), 1)
        self.assertEqual(self.count("aip_objectives"), 1)
        self.assertEqual(self.count("runs"), 1)
        self.assertEqual(self.count("events"), 1)

    def test_objective_insert_failure_rolls_back_run_and_event(self):
        self.store.db.execute("""CREATE TRIGGER fail_objective BEFORE INSERT ON aip_objectives
            BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.submit(request(), "fixture-client")
        for table in ("runs", "events", "aip_objectives"):
            self.assertEqual(self.count(table), 0)

    def test_request_id_conflict_does_not_create_run(self):
        req = request()
        self.store.submit(req, "fixture-client")
        req["title"] = "Changed request"
        with self.assertRaises(Refusal) as err:
            self.store.submit(req, "fixture-client")
        self.assertEqual(err.exception.status, 409)
        self.assertEqual(self.count("runs"), 1)

    def test_observe_only_cannot_run_record_capability(self):
        req = request()
        req["authority"]["max_effect"] = "observe"
        status, obj = self.store.submit(req, "fixture-client")
        self.assertEqual(status, 201)
        self.assertEqual(obj["state"], "blocked")
        self.assertEqual(self.count("runs"), 0)

    def test_unenforceable_constraints_block_rather_than_ignore(self):
        for i, fields in enumerate((
            {"start_condition": "Wait for a source event"},
            {"scope": {"project": "synthetic"}},
            {"constraints": {"deadline": "2027-01-01T00:00:00Z"}},
            {"constraints": {"budget": {"unit": "minutes", "limit": 0}}},
        )):
            req = request()
            req["client_request_id"] += str(i)
            req.update(fields)
            self.assertEqual(self.store.submit(req, "fixture-client")[1]["state"], "blocked")
        self.assertEqual(self.count("runs"), 0)

    def test_unverified_acceptance_predicate_blocks(self):
        req = request()
        req["acceptance"][0]["check"]["expect"] = {"arbitrary": "condition"}
        self.assertEqual(self.store.submit(req, "fixture-client")[1]["state"], "blocked")
        self.assertEqual(self.count("runs"), 0)

    def test_existing_fixture_submission_still_works(self):
        run = self.store.store.submit("engineering")
        self.assertEqual(self.store.store.get(run)["status"], "queued")
        self.assertEqual(self.count("runs"), 1)
        self.assertEqual(self.count("events"), 1)


if __name__ == "__main__":
    unittest.main()
