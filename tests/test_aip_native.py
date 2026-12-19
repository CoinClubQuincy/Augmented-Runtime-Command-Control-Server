"""ARC as an AIP 0.1 runtime, native profile: the shared conformance suite plus governance tests.

The agent CLI is a fake that records its argv and, when given file tools, writes a report into its
working directory, so every property is checked without a model or network."""
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "interop" / "aip" / "tools"))

import aip_conformance as conf  # noqa: E402
from aip_validate import validate  # noqa: E402

from arc_cli import aip_native  # noqa: E402

FAKE_AGENT = r'''#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
log = os.environ["HOME"] + "/calls.jsonl"
with open(log, "a") as f:
    f.write(json.dumps({"argv": args, "cwd": os.getcwd(), "env": sorted(os.environ)}) + "\n")
tools = args[args.index("--tools") + 1]
prompt = args[-1]
system = args[args.index("--system-prompt") + 1] if "--system-prompt" in args else ""
if "PLANFAIL" in prompt:
    sys.exit(1)
if tools == "":
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False,
                      "result": "1. Write report.md naming the Agency.\n2. Stop."}))
    sys.exit(0)
if "SLOW" in system:
    time.sleep(30)
if "EXECFAIL" in system:
    sys.exit(1)
body = "# Report\n\nThe Agency of Examples.\n" if "NOAGENCY" not in system else "# Report\n\nNothing here.\n"
open("report.md", "w").write(body)
if "SYMLINK" in system:
    os.symlink(os.environ["HOME"] + "/secret.txt", "leak.md")
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "Wrote report.md."}))
'''


def objective(intent="Write a short report naming an agency.", **extra):
    req = {"client_request_id": "native-" + secrets.token_hex(8), "title": "Agency report", "intent": intent,
           "acceptance": [{"id": "report", "description": "A Markdown report names an agency.",
                           "check": {"kind": "artifact", "media_type": "text/markdown", "contains": "Agency"}}],
           "authority": {"max_effect": "record"}}
    req.update(extra)
    return req


class NativeRuntime(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.home = t / "home"
        self.home.mkdir()
        (self.home / "secret.txt").write_text("credential")
        self.agent = t / "agent"
        self.agent.write_text(FAKE_AGENT)
        self.agent.chmod(self.agent.stat().st_mode | stat.S_IXUSR)
        self.db, self.ws = t / "aip.db", t / "workspaces"
        self.deny = [str(self.home / "secret.txt"), str(self.home / ".claude")]
        self.client_token, self.operator_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.start()

    def start(self):
        self.runtime = aip_native.Runtime(self.db, self.ws, self.agent, deny_read=self.deny, home=str(self.home))
        self.server, self.stop = aip_native.start(self.runtime, self.client_token, self.operator_token)
        base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.client = conf.Client(base, self.client_token, 10.0)
        self.operator = conf.Client(base, self.operator_token, 10.0)

    def tearDown(self):
        self.stop()
        self.runtime.store.close()
        self.tmp.cleanup()

    def settle(self, oid, states, wait=15.0):
        deadline = time.time() + wait
        while True:
            _, o = self.client.call("GET", f"/aip/v0.1/objectives/{oid}")
            if o["state"] in states or time.time() > deadline:
                return o
            time.sleep(0.05)

    def calls(self):
        p = self.home / "calls.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def submit(self, req):
        status, o = self.client.call("POST", "/aip/v0.1/objectives", req)
        self.assertIn(status, (200, 201), o)
        return o

    def approve(self, o, who=None, hash_=None):
        b = o["blockers"][0]
        return (who or self.operator).call("POST", f"/aip/v0.1/objectives/{o['id']}/approvals/{b['approval_id']}",
                                           {"decision": "approve", "request_hash": hash_ or b["action"]["request_hash"]})

    # ---- protocol ------------------------------------------------------------------------
    def test_shared_conformance_suite(self):
        suite = conf.Suite(self.client, objective(), objective(), 20.0, approver=self.operator, approve_objective=True)
        out = io.StringIO()
        with redirect_stdout(out):
            code = suite.run()
        self.assertEqual([r for r in suite.results if r[1] == "FAIL"], [], out.getvalue())
        self.assertEqual(code, 0, out.getvalue())

    def test_manifest_is_native_and_capability_is_valid(self):
        _, m = self.client.call("GET", "/.well-known/aip.json")
        self.assertEqual(validate("manifest", m), [])
        self.assertEqual(m["runtime"]["profile"], "native")
        _, caps = self.client.call("GET", "/aip/v0.1/capabilities")
        self.assertEqual([c["id"] for c in caps["capabilities"]], ["agent.workspace"])
        self.assertEqual(validate("capability", caps["capabilities"][0]), [])

    # ---- governance ----------------------------------------------------------------------
    def test_plan_then_exact_approval_then_verified_work(self):
        o = self.settle(self.submit(objective())["id"], {"awaiting_approval"})
        self.assertEqual(o["state"], "awaiting_approval")
        self.assertEqual(validate("objective", o), [])
        self.assertFalse((self.ws / o["id"]).exists(), "nothing is written before approval")
        self.assertEqual(len(self.calls()), 1, "only the planner ran")
        status, err = self.approve(o, who=self.client)
        self.assertEqual(status, 403, "the client credential can never decide")
        status, err = self.approve(o, hash_="sha256:" + "0" * 64)
        self.assertEqual(status, 409, "a decision for another hash is refused")
        status, _ = self.approve(o)
        self.assertEqual(status, 200)
        o = self.settle(o["id"], aip_native.TERMINAL)
        self.assertEqual(o["state"], "verified", o)
        _, ev = self.client.call("GET", f"/aip/v0.1/objectives/{o['id']}/evidence")
        self.assertEqual([(e["acceptance_id"], e["result"]) for e in ev["evidence"]], [("report", "pass")])
        _, arts = self.client.call("GET", f"/aip/v0.1/objectives/{o['id']}/artifacts")
        self.assertEqual([a["name"] for a in arts["artifacts"]], ["report.md"])
        status, data = self.client.call("GET", arts["artifacts"][0]["href"], raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"Agency", data)
        self.assertTrue(self.runtime.chain_intact(o["id"]), "events are hash-chained")
        types = [e["type"] for e in self.client.call("GET", f"/aip/v0.1/objectives/{o['id']}/events")[1]["events"]]
        for t in ("objective.accepted", "plan.revised", "approval.requested", "approval.decided", "artifact.created",
                  "evidence.recorded", "objective.verified"):
            self.assertIn(t, types)

    def test_planner_has_no_tools_and_executor_only_file_tools_confined(self):
        o = self.settle(self.submit(objective())["id"], {"awaiting_approval"})
        self.approve(o)
        self.settle(o["id"], aip_native.TERMINAL)
        plan, run = self.calls()
        self.assertEqual(plan["argv"][plan["argv"].index("--tools") + 1], "", "the planner has no tools")
        argv = run["argv"]
        self.assertEqual(argv[argv.index("--tools") + 1], "Read,Write,Edit,Glob,Grep", "no shell, web or other tools")
        self.assertIn("--strict-mcp-config", argv)
        self.assertNotIn("--mcp-config", argv)
        self.assertIn("--no-session-persistence", argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "acceptEdits")
        self.assertEqual(argv[-2], "--", "the prompt is never a flag")
        deny = json.loads(argv[argv.index("--settings") + 1])["permissions"]["deny"]
        secret = str(self.home / "secret.txt")
        for tool in ("Read", "Edit", "Write", "Glob", "Grep"):
            self.assertIn(f"{tool}(/{secret})", deny, "credential files are denied to every file tool")
        self.assertEqual(run["cwd"], os.path.realpath(self.ws / o["id"]))
        self.assertIn("1. Write report.md", argv[argv.index("--system-prompt") + 1], "the approved plan is what runs")
        self.assertNotIn("ANTHROPIC_API_KEY", run["env"])

    def test_denied_approval_fails_without_running(self):
        o = self.settle(self.submit(objective())["id"], {"awaiting_approval"})
        b = o["blockers"][0]
        self.operator.call("POST", f"/aip/v0.1/objectives/{o['id']}/approvals/{b['approval_id']}",
                           {"decision": "deny", "request_hash": b["action"]["request_hash"]})
        o = self.settle(o["id"], aip_native.TERMINAL)
        self.assertEqual(o["state"], "failed")
        self.assertEqual(len(self.calls()), 1, "the executor never ran")

    def test_unmet_acceptance_fails_with_fail_evidence(self):
        o = self.settle(self.submit(objective(intent="NOAGENCY please"))["id"], {"awaiting_approval"})
        self.approve(o)
        o = self.settle(o["id"], aip_native.TERMINAL)
        self.assertEqual(o["state"], "failed")
        _, ev = self.client.call("GET", f"/aip/v0.1/objectives/{o['id']}/evidence")
        self.assertEqual([e["result"] for e in ev["evidence"]], ["fail"])

    def test_agent_failures_are_failures_not_success(self):
        o = self.settle(self.submit(objective(intent="PLANFAIL"))["id"], aip_native.TERMINAL | {"awaiting_approval"})
        self.assertEqual(o["state"], "failed")
        o = self.settle(self.submit(objective(intent="EXECFAIL now"))["id"], {"awaiting_approval"})
        self.approve(o)
        self.assertEqual(self.settle(o["id"], aip_native.TERMINAL)["state"], "failed")

    def test_symlinked_output_is_never_served(self):
        o = self.settle(self.submit(objective(intent="SYMLINK too"))["id"], {"awaiting_approval"})
        self.approve(o)
        o = self.settle(o["id"], aip_native.TERMINAL)
        _, arts = self.client.call("GET", f"/aip/v0.1/objectives/{o['id']}/artifacts")
        self.assertEqual([a["name"] for a in arts["artifacts"]], ["report.md"], "a link out of the workspace is ignored")

    def test_unsupported_requests_are_blocked_honestly(self):
        cases = [
            objective(acceptance=[{"id": "m", "description": "A person checks it.", "check": {"kind": "manual"}}]),
            objective(authority={"max_effect": "observe"}),
            objective(start_condition="Only after Monday."),
            objective(constraints={"budget": {"unit": "usd", "limit": 1}}),
            objective(acceptance=[{"id": "c", "description": "Other capability.", "check": {"kind": "capability", "capability": "fixture.engineering"}}]),
        ]
        for req in cases:
            o = self.submit(req)
            self.assertEqual(o["state"], "blocked", req)
            self.assertEqual(o["blockers"][0]["kind"], "capability")
        time.sleep(0.5)
        self.assertEqual(self.calls(), [], "no agent ran for any blocked request")

    def test_idempotent_submission(self):
        req = objective()
        first = self.submit(req)
        status, again = self.client.call("POST", "/aip/v0.1/objectives", req)
        self.assertEqual((status, again["id"]), (200, first["id"]))
        changed = dict(req, title="Different")
        status, _ = self.client.call("POST", "/aip/v0.1/objectives", changed)
        self.assertEqual(status, 409)

    def test_cancel_during_execution_stops_the_agent(self):
        o = self.settle(self.submit(objective(intent="SLOW work"))["id"], {"awaiting_approval"})
        self.approve(o)
        time.sleep(1.0)
        status, c = self.client.call("POST", f"/aip/v0.1/objectives/{o['id']}/cancel", {})
        self.assertEqual((status, c["state"]), (200, "cancelled"))
        time.sleep(1.0)
        self.assertEqual(self.settle(o["id"], {"cancelled"})["state"], "cancelled", "a late agent exit changes nothing")

    def test_interrupted_execution_is_outcome_unknown_after_restart(self):
        o = self.settle(self.submit(objective(intent="SLOW work"))["id"], {"awaiting_approval"})
        self.approve(o)
        time.sleep(1.0)
        self.stop()
        if self.runtime.current:
            self.runtime.current[1].kill()
        self.runtime.store.close()
        self.start()
        o = self.settle(o["id"], {"outcome_unknown"}, wait=5)
        self.assertEqual(o["state"], "outcome_unknown", "never re-run after an interruption")
        self.assertEqual(o["blockers"][0]["kind"], "unknown-outcome")
        self.assertEqual(sum(1 for c in self.calls() if c["argv"][c["argv"].index("--tools") + 1]), 1)

    def test_work_continues_without_a_connected_client(self):
        o = self.settle(self.submit(objective())["id"], {"awaiting_approval"})
        self.approve(o)
        deadline = time.time() + 15
        while self.runtime.store.row(o["id"])["state"] not in aip_native.TERMINAL and time.time() < deadline:
            time.sleep(0.1)  # nobody polls over HTTP: the worker alone advances the objective
        self.assertEqual(self.runtime.store.row(o["id"])["state"], "verified")


class Units(unittest.TestCase):
    def test_plan_summary_skips_headings(self):
        from arc_cli.aip_native import plan_summary
        self.assertEqual(plan_summary("Plan:\n\n1. Use Write to create `a.txt`."), "1. Use Write to create `a.txt`.")
        self.assertEqual(plan_summary("## The plan\n- **Write** notes.md"), "Write** notes.md")
        self.assertEqual(plan_summary("Create report.md with totals."), "Create report.md with totals.")
        self.assertEqual(plan_summary("Plan:\n\n"), "the plan")
        self.assertEqual(len(plan_summary("x" * 400)), 160)

    def test_result_text_rejects_errors_and_cli_messages(self):
        self.assertIsNone(aip_native.result_text('{"is_error": true, "result": "x"}'))
        self.assertIsNone(aip_native.result_text('{"result": "Not logged in · Please run /login"}'))
        self.assertIsNone(aip_native.result_text("not json"))
        self.assertEqual(aip_native.result_text('{"subtype":"success","result":"done"}'), "done")


if __name__ == "__main__":
    unittest.main()
