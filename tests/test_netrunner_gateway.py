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
        self.assertEqual(len(data["capabilities"]), 8)
        self.assertTrue(all(row["effect"] == "observe" for row in data["capabilities"]))
        self.assertEqual(self.calls, [])

    def test_expanded_observation(self):
        status, data = self.request(path="/v1/observe/storage.status")
        self.assertEqual(status, 200)
        self.assertEqual(data["capability"], "storage.status")
        self.assertEqual(self.calls, ["storage.status"])

    def test_arbitrary_operation_not_exposed(self):
        self.assertEqual(self.request(path="/v1/observe/vm.destroy")[0], 404)
        self.assertEqual(self.calls, [])

    def test_discovery_requires_authentication(self):
        self.assertEqual(self.request(path="/v1/capabilities", token="wrong")[0], 401)
        self.assertEqual(self.calls, [])

    def test_no_post(self):
        self.assertEqual(self.request(method="POST")[0], 405)
        self.assertEqual(self.calls, [])
