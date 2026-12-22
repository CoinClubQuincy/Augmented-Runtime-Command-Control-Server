import http.client
import json
from pathlib import Path
import threading
import unittest
from http.server import HTTPServer
from netrunner_gateway.server import handler_for


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        def execute(capability, session):
            self.calls.append(capability)
            return {"ok": True, "schema": "arc.result/v1"}
        self.server = HTTPServer(("127.0.0.1", 0), handler_for("test-token", Path("unused"), execute))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method="GET", path="/v1/status", token="test-token"):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        connection.request(method, path, headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def test_status(self):
        status, data = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(data["capability"], "system.status")
        self.assertEqual(self.calls, ["system.status"])

    def test_bad_token(self):
        self.assertEqual(self.request(token="wrong")[0], 401)
        self.assertEqual(self.calls, [])

    def test_unknown_path(self):
        self.assertEqual(self.request(path="/v1/execute")[0], 404)
        self.assertEqual(self.calls, [])

    def test_capability_manifest(self):
        status, data = self.request(path="/v1/capabilities")
        self.assertEqual(status, 200)
        self.assertEqual(len(data["capabilities"]), 12)
        self.assertIn("backup.status", [row["id"] for row in data["capabilities"]])
        self.assertTrue(all(row["effect"] == "observe" for row in data["capabilities"]))
        self.assertEqual(self.calls, [])

    def test_expanded_observation(self):
        status, data = self.request(path="/v1/observe/storage.status")
        self.assertEqual(status, 200)
        self.assertEqual(data["capability"], "storage.status")
        self.assertEqual(self.calls, ["storage.status"])

    def test_backup_and_storage_inventory(self):
        for capability in ("backup.status", "storage.mounts", "storage.devices", "package.list"):
            status, data = self.request(path="/v1/observe/" + capability)
            self.assertEqual(status, 200)
            self.assertEqual(data["capability"], capability)
        self.assertEqual(self.calls, ["backup.status", "storage.mounts", "storage.devices", "package.list"])

    def test_arbitrary_operation_not_exposed(self):
        self.assertEqual(self.request(path="/v1/observe/vm.destroy")[0], 404)
        self.assertEqual(self.calls, [])

    def test_discovery_requires_authentication(self):
        self.assertEqual(self.request(path="/v1/capabilities", token="wrong")[0], 401)
        self.assertEqual(self.calls, [])

    def test_no_post(self):
        self.assertEqual(self.request(method="POST")[0], 405)
        self.assertEqual(self.calls, [])

    def test_jobs_health_requires_enabled_queue(self):
        self.assertEqual(self.request(path="/v1/jobs/health")[0], 404)


class EventFeedGatewayTests(unittest.TestCase):
    def setUp(self):
        class Feed:
            def events(self, cursor):
                return {"feed_id": "00000000-0000-0000-0000-000000000001",
                        "reset": False, "more": False, "next_cursor": cursor, "events": []}
        self.server = HTTPServer(("127.0.0.1", 0),
                                 handler_for("test-token", Path("unused"), jobs=Feed()))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, path, token="test-token"):
        with_connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            with_connection.request("GET", path, headers={"Authorization": "Bearer " + token})
            response = with_connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            with_connection.close()

    def test_event_feed_authentication(self):
        self.assertEqual(self.request("/v1/events/0", "wrong")[0], 401)

    def test_event_feed_cursor(self):
        status, payload = self.request("/v1/events/23")
        self.assertEqual(status, 200)
        self.assertEqual(payload["next_cursor"], 23)
        self.assertEqual(payload["events"], [])

    def test_event_feed_rejects_invalid_path(self):
        for path in ("/v1/events/-1", "/v1/events/nope", "/v1/events/123456789012345678901"):
            self.assertEqual(self.request(path)[0], 400)


class ObservationJobsTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from netrunner_gateway.jobs import ObservationJobs
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name) / "jobs"
        self.session = Path(self.temp.name) / "session"
        self.session.write_text("private")
        self.session.chmod(0o600)
        self.calls = []
        def execute(capability, _session):
            request_id = self.calls[-1] if self.calls else ""
            return {"schema": "arc.result/v1", "ok": True,
                    "command_id": capability, "request_id": request_id}
        self.jobs = ObservationJobs(self.directory, execute, self.session)
        self.addCleanup(self.jobs.close)
        self.addCleanup(self.temp.cleanup)

    def test_health_reports_worker_and_queue(self):
        health = self.jobs.health()
        self.assertFalse(health["worker_alive"])
        self.assertEqual(0, health["queue_depth"])

    def test_receipt_without_request_id_fails_with_safe_reason(self):
        import uuid
        self.jobs.executor = lambda capability, session: {
            "schema": "arc.result/v1", "ok": True,
            "command_id": capability}
        ident = str(uuid.uuid4())
        self.jobs.submit("system.status", ident)
        import time
        deadline = time.time() + 2
        while time.time() < deadline and self.jobs.get(ident)["state"] in {"queued", "running"}:
            time.sleep(0.01)
        job = self.jobs.get(ident)
        self.assertEqual("failed", job["state"])
        self.assertEqual("ValueError", job["last_error"])
        self.assertEqual("ValueError", job["result"]["error"])
