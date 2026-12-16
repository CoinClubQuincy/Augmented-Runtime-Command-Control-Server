"""Projection API: loopback only, loopback Host only, redacted events, no error text."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import projection_api
from projection_api import Handler, loopback_host

ACTOR = {"id": "human:test", "role": "pilot"}


class ProjectionApiTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def get(self, path, host=None, auth=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if auth:
            headers["Authorization"] = "Bearer test-session"
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response.status, json.loads(body or b"{}")

    def test_foreign_host_header_refused_before_authentication(self):
        with patch.object(Handler, "_actor", side_effect=AssertionError("must not authenticate")):
            status, body = self.get("/v1/snapshot", host="attacker.example:8787")
        self.assertEqual(status, 421)

    def test_loopback_host_names_accepted(self):
        for host in (f"localhost:{self.port}", f"[::1]:{self.port}", "127.0.0.1"):
            with patch.object(Handler, "_actor", return_value=None):
                status, _ = self.get("/v1/snapshot", host=host)
            self.assertEqual(status, 401, host)

    def test_events_are_redacted(self):
        rows = [{"kind": "command.failed", "payload": {"stderr": "password=hunter2hunter2 ghp_" + "a" * 36}}]
        with patch.object(Handler, "_actor", return_value=ACTOR), \
                patch.object(projection_api.StateStore, "__init__", return_value=None), \
                patch.object(projection_api.StateStore, "events", return_value=rows, create=True), \
                patch.object(projection_api.StateStore, "close", return_value=None, create=True):
            status, body = self.get("/v1/events?limit=5")
        self.assertEqual(status, 200)
        text = json.dumps(body)
        self.assertNotIn("hunter2hunter2", text)
        self.assertNotIn("ghp_aaaa", text)

    def test_bad_input_gives_400_not_a_traceback(self):
        with patch.object(Handler, "_actor", return_value=ACTOR):
            status, body = self.get("/v1/events?limit=lots")
        self.assertEqual((status, body), (400, {"error": "bad request"}))

    def test_snapshot_errors_carry_no_paths(self):
        with patch.object(Handler, "_actor", return_value=ACTOR), \
                patch.object(projection_api, "SNAPSHOT", projection_api.Path("/nonexistent/private/data-plane.json")):
            status, body = self.get("/v1/snapshot")
        self.assertEqual(status, 200)
        self.assertEqual(body["snapshot"]["error"], "FileNotFoundError")
        self.assertNotIn("/nonexistent", json.dumps(body))

    def test_bind_address_must_be_loopback(self):
        for host in ("127.0.0.1", "::1", "localhost"):
            self.assertEqual(loopback_host(host), host)
        for host in ("0.0.0.0", "::", "203.0.113.7", "example.com"):
            with self.assertRaises(ValueError):
                loopback_host(host)


if __name__ == "__main__":
    unittest.main()
