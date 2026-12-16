"""ARC as an AIP 0.1 runtime: the shared conformance suite, plus fixture-profile honesty."""
import io
import json
import secrets
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "interop" / "aip" / "tools"))

import aip_conformance as conf  # noqa: E402
import aip_selftest  # noqa: E402
from aip_validate import check_fixtures  # noqa: E402

from arc_cli import aip_server  # noqa: E402
from arc_cli.aip_tokens import Registry, TokenError  # noqa: E402


def fixture_objective(name="engineering"):
    return {"client_request_id": "arc-test-" + secrets.token_hex(8), "title": f"Fixture {name}",
            "intent": f"Run the {name} fixture demonstration.",
            "acceptance": [{"id": "fixed", "description": "The fixture's deterministic check passes.",
                            "check": {"kind": "capability", "capability": f"fixture.{name}"}}],
            "authority": {"max_effect": "record"}}


class ProtocolCopy(unittest.TestCase):
    def test_protocol_copy_is_unchanged_and_fixtures_hold(self):
        with redirect_stdout(io.StringIO()):
            self.assertTrue(aip_selftest.checksums_ok(), "interop/aip differs from CHECKSUMS.sha256")
            self.assertEqual(check_fixtures(), 0)


class RuntimeFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "aip.db"
        self.registry = Path(self.tmp.name) / "clients.db"
        reg = Registry(self.registry, create=True)
        self.client_id, self.client_token = reg.issue("test client", ["objectives:read", "objectives:write"], 3600, "agent")
        self.operator_id, self.operator_token = reg.issue("test operator", ["objectives:read-all", "approvals:decide"], 3600, "human")
        reg.close()
        self.start()

    def start(self):
        self.server, self.stop = aip_server.start(self.db, self.registry)
        base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.client = conf.Client(base, self.client_token, 10.0)
        self.operator = conf.Client(base, self.operator_token, 10.0)

    def tearDown(self):
        self.stop()
        self.tmp.cleanup()

    def settle(self, oid, states, wait=15.0):
        deadline = time.time() + wait
        while True:
            _, o = self.client.call("GET", f"/aip/v0.1/objectives/{oid}")
            if o["state"] in states or time.time() > deadline:
                return o
            time.sleep(0.05)


class ARCRuntime(RuntimeFixture):
    def test_shared_conformance_suite(self):
        suite = conf.Suite(self.client, fixture_objective(), fixture_objective(), 20.0,
                           approver=self.operator, approve_objective=True)
        out = io.StringIO()
        with redirect_stdout(out):
            code = suite.run()
        failed = [r for r in suite.results if r[1] == "FAIL"]
        skipped = [r for r in suite.results if r[1] == "SKIP"]
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(failed, [])
        self.assertEqual(skipped, [], "every conformance check should run against ARC")

    def test_manifest_declares_fixture_profile(self):
        _, m = self.client.call("GET", "/.well-known/aip.json", auth=False)
        self.assertEqual(m["runtime"]["profile"], "fixture")

    def test_work_beyond_the_fixture_profile_is_blocked_not_faked(self):
        _, o = self.client.call("POST", "/aip/v0.1/objectives", conf.default_objective())
        self.assertEqual(o["state"], "blocked")
        self.assertEqual(o["blockers"][0]["kind"], "capability")
        req = fixture_objective()
        req["roles"] = {"executor": {"skills": ["software-engineering"]}}
        _, o = self.client.call("POST", "/aip/v0.1/objectives", req)
        self.assertEqual(o["state"], "blocked")

    def test_every_fixture_verifies_after_exact_approval(self):
        for name in aip_server.CATALOG:
            _, o = self.client.call("POST", "/aip/v0.1/objectives", fixture_objective(name))
            o = self.settle(o["id"], {"awaiting_approval"})
            b = o["blockers"][0]
            status, _ = self.operator.call("POST", f"/aip/v0.1/objectives/{o['id']}/approvals/{b['approval_id']}",
                                           {"decision": "approve", "request_hash": b["action"]["request_hash"]})
            self.assertEqual(status, 200)
            o = self.settle(o["id"], {"verified", "failed"})
            self.assertEqual(o["state"], "verified", name)

    def test_client_credential_cannot_approve(self):
        _, o = self.client.call("POST", "/aip/v0.1/objectives", fixture_objective())
        o = self.settle(o["id"], {"awaiting_approval"})
        b = o["blockers"][0]
        status, body = self.client.call("POST", f"/aip/v0.1/objectives/{o['id']}/approvals/{b['approval_id']}",
                                        {"decision": "approve", "request_hash": b["action"]["request_hash"]})
        self.assertEqual(status, 403, body)

    def test_objective_survives_a_runtime_restart(self):
        _, o = self.client.call("POST", "/aip/v0.1/objectives", fixture_objective("research"))
        o = self.settle(o["id"], {"awaiting_approval"})
        self.stop()
        self.start()
        _, again = self.client.call("GET", f"/aip/v0.1/objectives/{o['id']}")
        self.assertEqual(again["state"], "awaiting_approval")
        self.assertEqual(again["acceptance_digest"], o["acceptance_digest"])
        b = again["blockers"][0]
        self.operator.call("POST", f"/aip/v0.1/objectives/{o['id']}/approvals/{b['approval_id']}",
                           {"decision": "approve", "request_hash": b["action"]["request_hash"]})
        self.assertEqual(self.settle(o["id"], {"verified", "failed"})["state"], "verified")

    def test_no_netrunner_specific_code(self):
        # AIP rule R7: the runtime treats every client alike.
        source = (ROOT / "arc_cli" / "aip_server.py").read_text(encoding="utf-8").lower()
        self.assertNotIn("netrunner", source)
        self.assertNotIn("user-agent", source)


if __name__ == "__main__":
    unittest.main()


class ClientTokenTests(RuntimeFixture):
    """Per-client tokens: scoped, expiring, revocable; approval only by a human principal."""

    def issue(self, name, scopes, principal="agent", ttl=3600, now=None):
        reg = Registry(self.registry)
        try:
            cid, token = reg.issue(name, scopes, ttl, principal, now=now)
        finally:
            reg.close()
        return cid, conf.Client(f"http://127.0.0.1:{self.server.server_address[1]}", token, 10.0)

    def registry_do(self, fn):
        reg = Registry(self.registry)
        try:
            return fn(reg)
        finally:
            reg.close()

    def test_legacy_shared_tokens_are_refused(self):
        legacy = conf.Client(f"http://127.0.0.1:{self.server.server_address[1]}", secrets.token_urlsafe(32), 10.0)
        status, body = legacy.call("GET", "/aip/v0.1/objectives")
        self.assertEqual(status, 401)

    def test_revoked_token_stops_on_the_next_request(self):
        cid, c = self.issue("phone", ["objectives:read"])
        self.assertEqual(c.call("GET", "/aip/v0.1/objectives")[0], 200)
        self.registry_do(lambda r: r.revoke(cid))
        self.assertEqual(c.call("GET", "/aip/v0.1/objectives")[0], 401)

    def test_expired_token_is_refused(self):
        _, c = self.issue("old", ["objectives:read"], ttl=60, now=time.time() - 120)
        self.assertEqual(c.call("GET", "/aip/v0.1/objectives")[0], 401)

    def test_rotation_replaces_and_revokes(self):
        cid, old = self.issue("desktop", ["objectives:read"])
        new_id, token = self.registry_do(lambda r: r.rotate(cid, 3600))
        new = conf.Client(old.base, token, 10.0)
        self.assertEqual(old.call("GET", "/aip/v0.1/objectives")[0], 401)
        self.assertEqual(new.call("GET", "/aip/v0.1/objectives")[0], 200)
        listed = {e["id"]: e for e in self.registry_do(lambda r: r.list())}
        self.assertEqual(listed[cid]["state"], "revoked")
        self.assertEqual(listed[new_id]["replaces"], cid)

    def test_a_read_only_token_cannot_submit_or_cancel(self):
        _, reader = self.issue("viewer", ["objectives:read"])
        status, _ = reader.call("POST", "/aip/v0.1/objectives", fixture_objective())
        self.assertEqual(status, 403)
        _, o = self.client.call("POST", "/aip/v0.1/objectives", fixture_objective())
        self.assertEqual(reader.call("POST", f"/aip/v0.1/objectives/{o['id']}/cancel", {})[0], 403)

    def test_a_client_sees_only_its_own_objectives(self):
        _, other = self.issue("other worker", ["objectives:read", "objectives:write"])
        _, mine = self.client.call("POST", "/aip/v0.1/objectives", fixture_objective())
        self.assertEqual(other.call("GET", f"/aip/v0.1/objectives/{mine['id']}")[0], 404)
        self.assertEqual(other.call("GET", f"/aip/v0.1/objectives/{mine['id']}/events")[0], 404)
        self.assertEqual(other.call("POST", f"/aip/v0.1/objectives/{mine['id']}/cancel", {})[0], 404)
        _, listing = other.call("GET", "/aip/v0.1/objectives")
        self.assertNotIn(mine["id"], [x["id"] for x in listing["objectives"]])
        _, everything = self.operator.call("GET", "/aip/v0.1/objectives")
        self.assertIn(mine["id"], [x["id"] for x in everything["objectives"]])

    def test_another_client_cannot_replay_a_client_request_id(self):
        _, other = self.issue("other worker", ["objectives:read", "objectives:write"])
        req = fixture_objective()
        self.client.call("POST", "/aip/v0.1/objectives", req)
        status, _ = other.call("POST", "/aip/v0.1/objectives", req)
        self.assertEqual(status, 409)

    def test_agent_tokens_can_never_decide_approvals(self):
        reg = Registry(self.registry)
        try:
            with self.assertRaises(TokenError):
                reg.issue("worker", ["approvals:decide"], 3600, "agent")
            with self.assertRaises(TokenError):
                reg.issue("founder", ["approvals:decide", "objectives:write"], 3600, "human")
            # Even a registry row forged to give an agent the scope is not honoured.
            cid, token = reg.issue("worker", ["objectives:read"], 3600, "agent")
            reg.db.execute("UPDATE clients SET scopes='approvals:decide objectives:read' WHERE id=?", (cid,))
        finally:
            reg.close()
        forged = conf.Client(self.client.base, token, 10.0)
        self.assertEqual(forged.call("GET", "/aip/v0.1/objectives")[0], 401)

    def test_submitting_client_cannot_approve_its_own_work(self):
        _, o = self.client.call("POST", "/aip/v0.1/objectives", fixture_objective())
        o = self.settle(o["id"], {"awaiting_approval"})
        b = o["blockers"][0]
        status, _ = self.client.call("POST", f"/aip/v0.1/objectives/{o['id']}/approvals/{b['approval_id']}",
                                     {"decision": "approve", "request_hash": b["action"]["request_hash"]})
        self.assertEqual(status, 403)

    def test_registry_must_be_private(self):
        import os
        os.chmod(self.registry, 0o644)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts a world-readable registry is rejected
        with self.assertRaises(TokenError):
            Registry(self.registry)
        os.chmod(self.registry, 0o600)

    def test_token_is_stored_only_as_a_digest(self):
        _, token = self.registry_do(lambda r: r.issue("x", ["objectives:read"], 60, "agent"))
        self.assertNotIn(token.split(".")[2].encode(), self.registry.read_bytes())

    def test_issuance_limits(self):
        reg = Registry(self.registry)
        try:
            for bad in (dict(scopes=[], ttl=60), dict(scopes=["admin"], ttl=60),
                        dict(scopes=["objectives:read"], ttl=91 * 86400), dict(scopes=["objectives:read"], ttl=0)):
                with self.assertRaises(TokenError, msg=bad):
                    reg.issue("x", bad["scopes"], bad["ttl"], "agent")
            with self.assertRaises(TokenError):
                reg.issue("x", ["objectives:read"], 60, "robot")
        finally:
            reg.close()

    def test_server_binds_loopback_only(self):
        with self.assertRaises(ValueError):
            aip_server.Server(self.db, self.registry, 0, host="0.0.0.0")

    def test_cli_never_prints_the_token(self):
        out = Path(self.tmp.name) / "cli.token"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = aip_server.main(["client", "issue", "--registry", str(self.registry), "--name", "cli",
                                  "--principal", "agent", "--scope", "objectives:read", "--ttl", "1h", "--out", str(out)])
        self.assertEqual(rc, 0)
        token = out.read_text().strip()
        self.assertNotIn(token.split(".")[2], buf.getvalue())
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
