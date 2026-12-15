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


class ARCRuntime(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "aip.db"
        self.client_token, self.operator_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.start()

    def start(self):
        self.server, self.stop = aip_server.start(self.db, self.client_token, self.operator_token)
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
