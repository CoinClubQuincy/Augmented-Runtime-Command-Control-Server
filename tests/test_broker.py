"""Credential broker: callers are identified by the kernel and get only what policy grants."""
import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from arc_cli import broker as broker_mod
from arc_cli.broker import (Audit, Broker, BrokerError, BrokerKeys, BrokerServer, KeyServiceBackend,
                            OpenBaoBackend, brokered_environment, load_config, peer_credentials,
                            validate_config)
from arc_cli.keyservice import KeyService
from tests.test_keyservice import MemoryProtector

UNIX = hasattr(socket, "AF_UNIX") and os.name == "posix"
ME = os.getuid() if UNIX else -1


def account() -> str:
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def config(**over):
    base = {"version": 1, "backend": {"type": "keyservice"}, "rate_per_minute": 100,
            "workloads": {
                "library": {"accounts": [account()], "secrets": ["library-signing-key", "missing-one"], "ttl_seconds": 600},
                "gateway": {"accounts": ["someone-else"], "secrets": ["gateway-token"]},
            }}
    base.update(over)
    return base


@unittest.skipUnless(UNIX, "Unix domain sockets and peer credentials")
class BrokerSocketTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="brk"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        self.keys = KeyService.init(self.dir / "vault", _protector=MemoryProtector(), actor="test")
        self.keys.put("library-signing-key", b"library-value-123")
        self.keys.put("gateway-token", b"gateway-value-456")
        self.keys.put("unlisted", b"unlisted-value-789")
        self.audit = Audit(self.dir / "audit" / "audit.jsonl")
        self.start(config())

    def start(self, cfg):
        self.broker = Broker(cfg, KeyServiceBackend(service=self.keys), self.audit)
        self.sock = self.dir / "b.sock"
        self.server = BrokerServer(self.sock, self.broker)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, payload):
        return broker_mod.request(payload, self.sock)

    def test_kernel_reports_the_caller(self):
        a, b = socket.socketpair(socket.AF_UNIX)
        with a, b:
            uid, pid = peer_credentials(a)
        self.assertEqual(uid, os.getuid())
        self.assertIn(pid, (os.getpid(), None))

    def test_granted_secret_is_served(self):
        self.assertEqual(BrokerKeys("library", self.sock).get("library-signing-key"), b"library-value-123")
        reply = self.ask({"v": 1, "op": "get", "workload": "library", "name": "library-signing-key"})
        self.assertEqual(reply["expires_in"], 600)

    def test_every_refusal_looks_the_same(self):
        cases = [
            {"v": 1, "op": "get", "workload": "library", "name": "unlisted"},      # exists, not granted
            {"v": 1, "op": "get", "workload": "library", "name": "gateway-token"},  # another workload's
            {"v": 1, "op": "get", "workload": "gateway", "name": "gateway-token"},  # account not allowed
            {"v": 1, "op": "get", "workload": "nope", "name": "library-signing-key"},
            {"v": 1, "op": "rotate", "workload": "library", "name": "library-signing-key"},
            {"v": 1, "op": "list", "workload": "gateway"},
        ]
        for payload in cases:
            self.assertEqual(self.ask(payload), {"ok": False, "error": "denied"}, payload)
        with self.assertRaises(BrokerError):
            BrokerKeys("gateway", self.sock).get("gateway-token")

    def test_missing_or_revoked_granted_secret(self):
        self.assertEqual(self.ask({"v": 1, "op": "get", "workload": "library", "name": "missing-one"})["error"], "not found")
        self.keys.revoke("library-signing-key")
        self.assertEqual(self.ask({"v": 1, "op": "get", "workload": "library", "name": "library-signing-key"})["error"],
                         "not found")

    def test_list_shows_only_granted_existing_names(self):
        self.assertEqual(BrokerKeys("library", self.sock).list(), [{"name": "library-signing-key"}])

    def test_clients_cannot_write(self):
        with self.assertRaises(BrokerError):
            BrokerKeys("library", self.sock).put("library-signing-key", b"x")
        with self.assertRaises(BrokerError):
            BrokerKeys("library", self.sock).get_or_create("new-name", "purpose")
        self.assertNotIn("new-name", [r["name"] for r in self.keys.list()])

    def test_malformed_requests(self):
        bad = self.ask({"v": 1, "op": "get", "workload": "library", "name": "library-signing-key", "extra": 1})
        self.assertEqual(bad["error"], "bad request")
        self.assertEqual(self.ask({"v": 2})["error"], "bad request")
        with socket.socket(socket.AF_UNIX) as conn:
            conn.connect(str(self.sock))
            conn.sendall(b"x" * 9000)
            conn.shutdown(socket.SHUT_WR)
            self.assertIn(b"bad request", conn.recv(4096))

    def test_rate_limit(self):
        self.server.shutdown(); self.server.server_close()
        self.start(config(rate_per_minute=3))
        payload = {"v": 1, "op": "get", "workload": "library", "name": "library-signing-key"}
        results = [self.ask(payload).get("error") for _ in range(4)]
        self.assertEqual(results, [None, None, None, "rate limited"])

    def test_audit_has_no_values_and_detects_tampering(self):
        self.ask({"v": 1, "op": "get", "workload": "library", "name": "library-signing-key"})
        self.ask({"v": 1, "op": "get", "workload": "library", "name": "unlisted"})
        raw = self.audit.path.read_bytes()
        for value in (b"library-value-123", b"unlisted-value-789", base64.b64encode(b"library-value-123")):
            self.assertNotIn(value, raw)
        entries = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual([e["decision"] for e in entries], ["granted", "denied"])
        self.assertEqual(entries[0]["uid"], os.getuid())
        self.assertEqual(self.audit.verify(), (True, 2))
        self.audit.path.write_bytes(raw.replace(b'"denied"', b'"granted"'))
        self.assertEqual(self.audit.verify(), (False, 2))

    def test_socket_is_not_world_accessible_and_never_replaces_a_file(self):
        self.assertEqual(os.stat(self.sock).st_mode & 0o777, 0o600)
        target = self.dir / "plain"
        target.write_text("keep")
        with self.assertRaises(BrokerError):
            BrokerServer(target, self.broker)
        self.assertEqual(target.read_text(), "keep")

    def test_registry_secrets_reach_only_the_child(self):
        with patch.dict(os.environ, {"ARC_BROKER_SOCKET": str(self.sock)}):
            self.assertEqual(brokered_environment("library", {"SIGNING": "library-signing-key"}),
                             {"SIGNING": "library-value-123"})
            with self.assertRaises(BrokerError):
                brokered_environment("library", {"X": "gateway-token"})

    def test_registered_command_injects_brokered_secret(self):
        from arc_cli import runtime
        from arc_cli.registry import Command
        cmd = Command({"id": "t.run", "path": "t run", "provider": "process", "argv": ["true"],
                       "effect": "observe", "summary": "t", "workload": "library",
                       "secrets": {"TOOL_SIGNING": "library-signing-key"}})
        with patch.dict(os.environ, {"ARC_BROKER_SOCKET": str(self.sock), "GH_TOKEN": "planted"}):
            env = runtime.command_env(cmd)
        self.assertEqual(env["TOOL_SIGNING"], "library-value-123")
        self.assertNotIn("GH_TOKEN", env)


class BrokerConfigTests(unittest.TestCase):
    def test_validation(self):
        self.assertEqual(validate_config(config()), [])
        bad = config(extra=1, rate_per_minute=0)
        bad["workloads"]["library"]["ttl_seconds"] = 3600
        bad["workloads"]["gateway"]["accounts"] = ["root"]
        bad["workloads"]["Bad Name"] = {}
        bad["workloads"]["x"] = {"accounts": ["a"], "secrets": ["../escape"]}
        errors = " | ".join(validate_config(bad))
        for expected in ("unknown setting: extra", "rate_per_minute", "ttl_seconds", "root is not",
                         "invalid workload name", "secrets must list"):
            self.assertIn(expected, errors)
        for address in ("http://198.51.100.5:8200", "ftp://x", "http://example.com"):
            self.assertTrue(validate_config(config(backend={"type": "openbao", "address": address})), address)
        self.assertEqual(validate_config(config(backend={"type": "openbao", "address": "http://127.0.0.1:8200"})), [])

    @unittest.skipUnless(UNIX, "file ownership")
    def test_file_must_be_root_owned_and_not_writable_by_others(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "broker.json"
            path.write_text(json.dumps(config()))
            os.chmod(path, 0o644)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts an other-readable broker config is rejected
            with self.assertRaises(BrokerError):
                load_config(path)  # owned by this account, not root
            self.assertIn("workloads", load_config(path, owner=ME))
            os.chmod(path, 0o664)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts a group-writable broker config is rejected
            with self.assertRaises(BrokerError):
                load_config(path, owner=ME)
            os.chmod(path, 0o644)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts a non-root-owned broker config is rejected
            link = Path(d) / "link.json"
            link.symlink_to(path)
            with self.assertRaises(BrokerError):
                load_config(link, owner=ME)

    @unittest.skipUnless(UNIX, "Unix")
    def test_broker_refuses_root(self):
        with tempfile.TemporaryDirectory() as d, patch("os.getuid", return_value=0), \
                patch.object(broker_mod, "load_config", return_value=config()):
            self.assertEqual(broker_mod.main(["serve", "--config", str(Path(d) / "c.json")]), 2)


class FakeOpenBao(BaseHTTPRequestHandler):
    """Test double of the two OpenBao endpoints the broker uses, with per-role policy."""
    roles = {("role-library", "sid-library"): ["library-signing-key"], ("role-gw", "sid-gw"): ["gateway-token"]}
    store = {"library-signing-key": {"value": base64.b64encode(b"\x00binary").decode(), "encoding": "base64"},
             "gateway-token": {"value": "plain-gw-token"}}
    tokens: dict = {}
    logins: list = []
    revoked: set = set()

    def log_message(self, *args):
        pass

    def _send(self, status, doc=None):
        body = json.dumps(doc or {}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        doc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        allowed = self.roles.get((doc.get("role_id"), doc.get("secret_id")))
        if self.path != "/v1/auth/approle/login" or allowed is None:
            return self._send(400)
        token = f"tok-{len(self.logins)}"
        self.logins.append(doc["role_id"])
        self.tokens[token] = allowed
        self._send(200, {"auth": {"client_token": token, "lease_duration": 3600}})

    def do_GET(self):
        token = self.headers.get("X-Vault-Token")
        allowed = self.tokens.get(token)
        if allowed is None or token in self.revoked:
            return self._send(403)
        kind, name = self.path.split("/")[3], self.path.split("/")[4]
        if name not in allowed:
            return self._send(403)
        if name not in self.store:
            return self._send(404)
        if kind == "metadata":
            return self._send(200, {"data": {"current_version": 3}})
        self._send(200, {"data": {"data": self.store[name], "metadata": {"version": 3}}})


class OpenBaoBackendTests(unittest.TestCase):
    def setUp(self):
        FakeOpenBao.tokens, FakeOpenBao.logins, FakeOpenBao.revoked = {}, [], set()
        self.http = HTTPServer(("127.0.0.1", 0), FakeOpenBao)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.now = [0.0]
        creds = {"library": ("role-library", "sid-library"), "gateway": ("role-gw", "sid-gw")}
        self.backend = OpenBaoBackend(f"http://127.0.0.1:{self.http.server_port}", "arc",
                                      credentials=lambda w: creds[w], clock=lambda: self.now[0])

    def test_reads_with_the_workload_role_and_decodes(self):
        self.assertEqual(self.backend.read("library", "library-signing-key"), (b"\x00binary", 3))
        self.assertEqual(self.backend.read("gateway", "gateway-token"), (b"plain-gw-token", 3))
        self.assertEqual(FakeOpenBao.logins, ["role-library", "role-gw"])

    def test_openbao_enforces_policy_too(self):
        with self.assertRaises(BrokerError):
            self.backend.read("library", "gateway-token")

    def test_token_reused_until_ttl_then_renewed(self):
        self.backend.read("library", "library-signing-key")
        self.backend.read("library", "library-signing-key")
        self.assertEqual(len(FakeOpenBao.logins), 1)
        self.now[0] += 900  # lease was 3600 but the broker caps tokens at 15 minutes
        self.backend.read("library", "library-signing-key")
        self.assertEqual(len(FakeOpenBao.logins), 2)

    def test_revoked_token_triggers_one_fresh_login(self):
        self.backend.read("library", "library-signing-key")
        FakeOpenBao.revoked.update(FakeOpenBao.tokens)
        self.assertEqual(self.backend.read("library", "library-signing-key")[0], b"\x00binary")
        self.assertEqual(len(FakeOpenBao.logins), 2)

    def test_missing_secret_and_exists(self):
        FakeOpenBao.roles[("role-library", "sid-library")] = ["library-signing-key", "absent"]
        self.assertFalse(self.backend.exists("library", "absent"))
        self.assertTrue(self.backend.exists("library", "library-signing-key"))
        with self.assertRaisesRegex(BrokerError, "not found"):
            self.backend.read("library", "absent")

    def test_bad_login_and_remote_http_refused(self):
        bad = OpenBaoBackend(f"http://127.0.0.1:{self.http.server_port}", credentials=lambda w: ("x", "y"))
        with self.assertRaises(BrokerError):
            bad.read("library", "library-signing-key")
        with self.assertRaises(BrokerError):
            OpenBaoBackend("http://192.0.2.10:8200")

    def test_credentials_come_from_systemd(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "openbao-library.role-id").write_text("role-library\n")
            (Path(d) / "openbao-library.secret-id").write_text("sid-library\n")
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": d}):
                backend = OpenBaoBackend(f"http://127.0.0.1:{self.http.server_port}")
                self.assertEqual(backend.read("library", "library-signing-key")[0], b"\x00binary")
                with self.assertRaises(BrokerError):
                    backend.read("gateway", "gateway-token")  # no credential delivered for that workload


class HostKeysTests(unittest.TestCase):
    def test_broker_preferred_when_socket_present(self):
        with patch.object(broker_mod, "available", return_value=True):
            self.assertIsInstance(broker_mod.host_keys("library"), BrokerKeys)
        with patch.object(broker_mod, "available", return_value=False), \
                patch.object(KeyService, "configured", return_value=False):
            self.assertIsNone(broker_mod.host_keys("library"))

    def test_workload_names_checked(self):
        with self.assertRaises(BrokerError):
            BrokerKeys("../x")

    def test_registry_validates_secrets(self):
        from arc_cli.procenv import registry_secret_errors
        self.assertEqual(registry_secret_errors("c", {"TOOL_TOKEN": "tool-token"}, "library"), [])
        self.assertTrue(registry_secret_errors("c", {"ARC_ACTOR": "x"}, None))
        self.assertTrue(registry_secret_errors("c", {"OK": "../x"}, None))
        self.assertTrue(registry_secret_errors("c", ["x"], None))
        self.assertTrue(registry_secret_errors("c", None, "Bad"))


if __name__ == "__main__":
    unittest.main()
