"""ARC Desktop's AIP client: correct against ARC's own runtime, and distrustful of any runtime."""
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from arc_cli import aip_server, desktop_model
from arc_cli.aip_client import AIPClient, AIPError, check_origin
from arc_cli.aip_tokens import Registry

ROOT = Path(__file__).resolve().parents[1]
VALID = ROOT / "interop" / "aip" / "fixtures" / "valid"


def fixture_objective(name="engineering"):
    return {"client_request_id": "desk-" + secrets.token_hex(8), "title": f"Fixture {name}",
            "intent": f"Run the {name} fixture demonstration.",
            "acceptance": [{"id": "fixed", "description": "The fixture's deterministic check passes.",
                            "check": {"kind": "capability", "capability": f"fixture.{name}"}}],
            "authority": {"max_effect": "record"}}


class AgainstARCRuntime(unittest.TestCase):
    """The client and view model over ARC's fixture AIP runtime, end to end."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        db, registry = Path(self.tmp.name) / "aip.db", Path(self.tmp.name) / "clients.db"
        reg = Registry(registry, create=True)
        _, self.writer_token = reg.issue("desktop session", ["objectives:read-all", "objectives:write"], 30 * 86400, "human")
        _, self.decide_token = reg.issue("desktop approvals", ["objectives:read-all", "approvals:decide"], 3600, "human")
        _, self.other_token = reg.issue("someone else", ["objectives:read", "objectives:write"], 3600, "agent")
        reg.close()
        self.server, stop = aip_server.start(db, registry)
        self.addCleanup(stop)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.session = AIPClient(self.base, lambda: self.writer_token)
        self.approver = AIPClient(self.base, lambda: self.decide_token)

    def settle(self, oid, states, wait=15.0):
        deadline = time.time() + wait
        while time.time() < deadline:
            obj = self.session.objective(oid)
            if obj["state"] in states:
                return obj
            time.sleep(0.05)
        self.fail(f"{oid} never reached {states}")

    def test_manifest_and_capabilities(self):
        manifest = self.session.connect()
        caps = self.session.capabilities()
        health = desktop_model.runtime_health(self.base, manifest, caps)
        self.assertEqual(health.profile, "fixture")
        self.assertIn("no real external effects", health.profile_note)
        self.assertIn("loopback", health.transport)
        self.assertEqual(health.capabilities_by_effect, (("record", len(caps)),))

    def test_session_describes_the_credential_and_never_the_secret(self):
        me = self.session.session()
        self.assertEqual((me["name"], me["principal"]), ("desktop session", "human"))
        self.assertEqual(me["scopes"], ["objectives:read-all", "objectives:write"])
        text = json.dumps(me)
        secret = self.writer_token.split(".")[-1]
        self.assertNotIn(secret, text)
        self.assertNotIn(hashlib.sha256(secret.encode()).hexdigest(), text)
        lines, warnings = desktop_model.credential_summary(me, time.time())
        self.assertEqual(warnings, [])
        self.assertTrue(any("Expires" in line for line in lines))
        _, warnings = desktop_model.credential_summary(self.approver.session(), time.time())
        self.assertTrue(any("can decide approvals" in w for w in warnings))

    def test_objective_lifecycle_is_read_and_decided_only_through_aip(self):
        obj = self.session.submit(fixture_objective())
        waiting = self.settle(obj["id"], {"awaiting_approval"})
        [req] = desktop_model.approval_requests(waiting)
        self.assertEqual(req.effect, "record")
        self.assertIn("revision 1", req.plan)
        self.assertTrue(any(line.startswith("execute:") for line in req.plan))
        self.assertTrue(any("exact request hash" in line for line in req.lines()))
        row = desktop_model.objective_row(waiting)
        self.assertTrue(row.needs_you)

        with self.assertRaises(AIPError) as wrong:  # R4: only the exact hash is honoured
            self.approver.decide(obj["id"], req.approval_id, "approve", "sha256:" + "0" * 64)
        self.assertEqual(wrong.exception.status, 409)
        with self.assertRaises(AIPError) as writer:  # the credential that asks for work cannot approve it
            self.session.decide(obj["id"], req.approval_id, "approve", req.request_hash)
        self.assertEqual(writer.exception.status, 403)

        self.approver.decide(obj["id"], req.approval_id, "approve", req.request_hash)
        done = self.settle(obj["id"], {"verified", "failed"})
        self.assertEqual(done["state"], "verified")

        pages = list(self.session.all_events(obj["id"], page=3))
        events = [e for p in pages for e in p.events]
        self.assertEqual([e["seq"] for e in events], list(range(1, len(events) + 1)))
        self.assertFalse(any(p.gaps for p in pages))
        self.assertIn("objective.verified", [e["type"] for e in events])

        [art] = self.session.artifacts(obj["id"])
        data = self.session.artifact_bytes(art)
        self.assertEqual("sha256:" + hashlib.sha256(data).hexdigest(), art["sha256"])

        evidence = self.session.evidence(obj["id"])
        g = desktop_model.graph(done, evidence)
        self.assertEqual(g.criteria, [("fixed", "The fixture's deterministic check passes.", "pass")])
        self.assertTrue(all(s.state == "done" for s in g.steps))
        self.assertEqual(desktop_model.approval_requests(done), [])

    def test_blocked_objective_is_shown_as_blocked(self):
        req = fixture_objective()
        req["acceptance"][0]["check"] = {"kind": "artifact", "media_type": "text/markdown", "contains": "x"}
        obj = self.session.submit(req)
        row = desktop_model.objective_row(obj)
        self.assertEqual(row.label, "Blocked")
        self.assertIn("fixture profile", row.note)
        self.assertTrue(desktop_model.graph(obj, []).unplanned)

    def test_another_clients_objective_is_not_visible_to_it(self):
        mine = self.session.submit(fixture_objective())
        other = AIPClient(self.base, lambda: self.other_token)
        self.assertEqual(other.objectives(), [])
        with self.assertRaises(AIPError) as e:
            other.objective(mine["id"])
        self.assertEqual(e.exception.status, 404)

    def test_cancel(self):
        obj = self.session.submit(fixture_objective())
        self.settle(obj["id"], {"awaiting_approval"})
        self.assertEqual(self.session.cancel(obj["id"])["state"], "cancelled")

    def test_bad_token_is_refused_and_never_echoed(self):
        secret = "arc1.tk-0000000000000000." + "A" * 43
        bad = AIPClient(self.base, lambda: secret)
        with self.assertRaises(AIPError) as e:
            bad.objectives()
        self.assertEqual(e.exception.status, 401)
        self.assertNotIn(secret, str(e.exception))
        self.assertNotIn(secret, repr(bad))


class Hostile(BaseHTTPRequestHandler):
    """A runtime under the test's control. ``routes`` maps path to (status, headers, body)."""
    routes: dict = {}
    seen: list = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.seen.append((self.path, self.headers.get("Authorization")))
        status, headers, body = self.routes.get(self.path.split("?")[0], (404, {}, b'{"error":{"code":"not_found","message":"x"}}'))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except ConnectionError:
            pass  # the client stopped reading an oversized reply, as it should


def manifest(**endpoints):
    m = json.loads((VALID / "manifest.reference.json").read_text())
    m["endpoints"] = {"capabilities": "/aip/v0.1/capabilities", "objectives": "/aip/v0.1/objectives", **endpoints}
    return m


class AgainstHostileRuntime(unittest.TestCase):
    def setUp(self):
        Hostile.routes, Hostile.seen = {}, []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Hostile)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.token = "arc1.tk-1111111111111111." + "B" * 43
        self.client = AIPClient(self.base, lambda: self.token)

    def serve(self, path, body, status=200, headers=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        Hostile.routes[path] = (status, {"Content-Type": "application/json", **(headers or {})}, raw)

    def protocol_error(self, fn, *a):
        with self.assertRaises(AIPError) as e:
            fn(*a)
        self.assertIn(e.exception.code, ("protocol", "too_large"), e.exception)
        return e.exception

    def test_transport_rules(self):
        for bad in ("http://example.com", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:1", "https://h/x?token=1", "127.0.0.1:80"):
            with self.assertRaises(AIPError, msg=bad):
                check_origin(bad)
        self.assertEqual(check_origin("https://arc.example/"), "https://arc.example")
        self.assertEqual(check_origin("http://[::1]:8771"), "http://[::1]:8771")
        self.assertEqual(check_origin("http://localhost:8771"), "http://localhost:8771")

    def test_redirect_is_not_followed_and_the_token_goes_nowhere_else(self):
        catcher = ThreadingHTTPServer(("127.0.0.1", 0), Hostile)
        threading.Thread(target=catcher.serve_forever, daemon=True).start()
        self.addCleanup(catcher.server_close)
        self.addCleanup(catcher.shutdown)
        self.serve("/.well-known/aip.json", manifest())
        elsewhere = f"http://127.0.0.1:{catcher.server_address[1]}/steal"
        self.serve("/aip/v0.1/objectives", b"", status=302, headers={"Location": elsewhere})
        self.protocol_error(self.client.objectives)
        self.assertNotIn("/steal", [p for p, _ in Hostile.seen])

    def test_endpoint_on_another_origin_is_refused(self):
        self.serve("/.well-known/aip.json", manifest(objectives="https://elsewhere.example/aip/v0.1/objectives"))
        self.protocol_error(self.client.connect)
        self.serve("/.well-known/aip.json", manifest(objectives="//elsewhere.example/aip"))
        self.protocol_error(self.client.connect)

    def test_invalid_payloads_are_errors_not_partial_results(self):
        self.serve("/.well-known/aip.json", {"protocol": "aip"})
        self.protocol_error(self.client.connect)
        self.serve("/.well-known/aip.json", manifest())
        obj = json.loads((VALID / "objective.awaiting-approval.json").read_text())
        obj["state"] = "done-ish"
        self.serve("/aip/v0.1/objectives", {"objectives": [obj], "next": None})
        self.protocol_error(self.client.objectives)
        self.serve("/aip/v0.1/objectives", b"not json")
        self.protocol_error(self.client.objectives)

    def test_tampered_artifact_is_refused(self):
        self.serve("/.well-known/aip.json", manifest())
        art = json.loads((VALID / "artifact.report.json").read_text())
        art.update(objective_id="ob-1", href="/files/report", bytes=5, sha256="sha256:" + hashlib.sha256(b"hello").hexdigest())
        self.serve("/files/report", b"HELLO")
        self.protocol_error(self.client.artifact_bytes, art)
        self.serve("/files/report", b"hello")
        self.assertEqual(self.client.artifact_bytes(art), b"hello")
        art["href"] = "https://elsewhere.example/files/report"
        self.protocol_error(self.client.artifact_bytes, art)

    def test_event_gap_and_foreign_events_are_reported(self):
        self.serve("/.well-known/aip.json", manifest())
        ev = lambda seq, oid="ob-1": {"objective_id": oid, "seq": seq, "at": "2026-12-07T00:00:00Z", "type": "step.finished", "data": {}}
        self.serve("/aip/v0.1/objectives/ob-1/events", {"events": [ev(1), ev(2), ev(4)], "next": "3"})
        self.assertEqual(self.client.events("ob-1").gaps, [(3, 4)])
        self.serve("/aip/v0.1/objectives/ob-1/events", {"events": [ev(1, "ob-2")], "next": "1"})
        self.protocol_error(self.client.events, "ob-1")

    def test_session_is_optional_and_checked(self):
        self.serve("/.well-known/aip.json", manifest())
        self.assertIsNone(self.client.session())  # 404: the runtime does not offer it
        self.serve("/aip/v0.1/session", {"client_id": "x", "name": "x", "principal": "human", "scopes": ["a"],
                                         "expires_at": "2027-01-01T00:00:00Z", "token": "leaked"})
        self.protocol_error(self.client.session)

    def test_oversized_reply_is_refused(self):
        self.serve("/.well-known/aip.json", manifest())
        self.serve("/aip/v0.1/objectives", b"{" + b" " * (9 * 1024 * 1024) + b"}")
        self.protocol_error(self.client.objectives)

    def test_path_injection_in_identifiers_is_refused(self):
        self.serve("/.well-known/aip.json", manifest())
        for oid in ("../capabilities", "ob-1/../../x", "ob 1", ""):
            with self.assertRaises(AIPError, msg=oid):
                self.client.objective(oid)

    def test_token_is_sent_only_to_authenticated_endpoints(self):
        self.serve("/.well-known/aip.json", manifest())
        self.client.connect()
        self.assertEqual(Hostile.seen, [("/.well-known/aip.json", None)])


class ViewModelRules(unittest.TestCase):
    def test_rows_needing_a_decision_come_first(self):
        obj = json.loads((VALID / "objective.awaiting-approval.json").read_text())
        done = dict(obj, id="ob-2", state="verified", blockers=[])
        running = dict(obj, id="ob-3", state="running", blockers=[])
        rows = desktop_model.sort_rows([desktop_model.objective_row(o) for o in (done, running, obj)])
        self.assertEqual([r.id for r in rows], ["ob-1", "ob-3", "ob-2"])

    def test_approval_card_carries_the_exact_action(self):
        obj = json.loads((VALID / "objective.awaiting-approval.json").read_text())
        [req] = desktop_model.approval_requests(obj)
        text = "\n".join(req.lines())
        for part in ("files.write", "Write report.md", obj["blockers"][0]["action"]["request_hash"], obj["acceptance_digest"]):
            self.assertIn(part, text)

    def test_credential_warnings(self):
        soon = {"client_id": "c", "name": "n", "principal": "agent", "scopes": ["objectives:read"],
                "expires_at": "2026-12-08T00:00:00Z"}
        _, warnings = desktop_model.credential_summary(soon, time.mktime((2026, 12, 7, 0, 0, 0, 0, 0, 0)))
        self.assertEqual(len(warnings), 2)
        lines, warnings = desktop_model.credential_summary(None, time.time())
        self.assertIn("does not describe", lines[0])

    def test_approval_subject_is_verified_over_the_bytes_as_sent(self):
        plan = '{"steps":[{"id":"publish","n":1.0}],"title":"Write report.md"}'  # 1.0 kept as sent
        good = "sha256:" + hashlib.sha256(plan.encode()).hexdigest()
        self.assertEqual(desktop_model.verified_subject(good, plan)["title"], "Write report.md")
        reencoded = json.dumps(json.loads(plan), sort_keys=True, separators=(",", ":"))
        self.assertIsNone(desktop_model.verified_subject(good, plan.replace("report", "secrets")))
        self.assertIsNone(desktop_model.verified_subject("sha256:" + "0" * 64, plan))
        self.assertIsNone(desktop_model.verified_subject(good, {"steps": []}))
        self.assertEqual(reencoded, plan)  # Python keeps 1.0; a JS client would write 1, which is why bytes are hashed

    def test_helper_is_asked_only_about_a_verified_subject(self):
        plan = '{"steps":[{"id":"publish"}],"title":"Write report.md"}'
        h = "sha256:" + hashlib.sha256(plan.encode()).hexdigest()
        args = ("http://127.0.0.1:8770", "ob-1", "ap-1")
        req = desktop_model.helper_request(*args, "approve", plan, h, "ch-1", "human:owner")
        self.assertEqual(req["request_hash"], h)
        self.assertIsNone(desktop_model.helper_request(*args, "approve", plan + " ", h, "ch-1", "human:owner"))
        self.assertIsNone(desktop_model.helper_request(*args, "approve-all", plan, h, "ch-1", "human:owner"))
        self.assertIsNone(desktop_model.helper_request(*args, "approve", plan, h, "", "human:owner"))
        self.assertIsNone(desktop_model.helper_request(*args, "approve", plan, h, "ch-1", ""))
        self.assertEqual(req["plan_sha256"], h)
        with self.assertRaises(RuntimeError):  # AIPError: plain HTTP to a non-loopback host
            desktop_model.helper_request("http://evil.example:80", "ob-1", "ap-1", "approve", plan, h, "ch-1", "human:owner")

    def test_envelope_is_forwarded_only_if_it_states_what_was_asked(self):
        plan = '{"title":"x"}'
        h = "sha256:" + hashlib.sha256(plan.encode()).hexdigest()
        req = desktop_model.helper_request("http://127.0.0.1:8770", "ob-1", "ap-1", "deny", plan, h, "ch-1", "human:owner",
                                           reason="not now")
        env = {"v": "aip-decision/1", "origin": req["origin"], "objective_id": "ob-1", "approval_id": "ap-1",
               "decision": "deny", "request_hash": h, "plan_sha256": h, "principal_id": "human:owner",
               "reason_sha256": "sha256:" + hashlib.sha256(b"not now").hexdigest(), "challenge": "ch-1", "signed_at": "2026-12-08T07:00:00Z",
               "key_id": "sha256:" + "a" * 64}
        ok = json.dumps(env, sort_keys=True, separators=(",", ":"))
        self.assertEqual(desktop_model.checked_envelope(req, ok)["decision"], "deny")
        for k, v in (("decision", "approve"), ("approval_id", "ap-2"), ("challenge", "ch-0"),
                     ("request_hash", "sha256:" + "0" * 64), ("origin", "http://127.0.0.1:9999"),
                     ("v", "aip-decision/0"), ("key_id", "a" * 64), ("plan_sha256", "sha256:" + "1" * 64),
                     ("principal_id", "agent:worker"), ("reason_sha256", None)):
            self.assertIsNone(desktop_model.checked_envelope(req, json.dumps(dict(env, **{k: v}))), k)
        self.assertIsNone(desktop_model.checked_envelope(req, "not json"))
        self.assertIsNone(desktop_model.checked_envelope(req, env))

    def test_unknown_outcome_is_never_shown_as_failure(self):
        obj = json.loads((VALID / "objective.awaiting-approval.json").read_text())
        row = desktop_model.objective_row(dict(obj, state="outcome_unknown", blockers=[]))
        self.assertIn("reconcile", row.label)
        self.assertFalse(row.terminal)


class DesktopResourceTests(unittest.TestCase):
    def test_frozen_validator_uses_bundled_schema_directory(self):
        from unittest.mock import patch
        import aip_validate
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(sys, "_MEIPASS", directory, create=True):
                self.assertEqual(aip_validate.resource_root(),
                                 Path(directory) / "interop" / "aip")

    def test_non_advancing_event_cursor_is_refused(self):
        from unittest.mock import patch
        from arc_cli.aip_client import EventPage
        client = AIPClient("http://127.0.0.1:8771", lambda: "")
        with patch.object(client, "events", return_value=EventPage([{"seq": 1}], "same", [])):
            with self.assertRaises(AIPError):
                list(client.all_events("ob-test"))


class DesktopScopeTests(unittest.TestCase):
    def test_reconnect_discards_all_previous_runtime_results(self):
        scope = desktop_model.DesktopScope()
        first = scope.capture()
        detail = scope.capture(True)
        scope.reconnect()
        self.assertFalse(scope.accepts(first))
        self.assertFalse(scope.accepts(detail))
        self.assertTrue(scope.accepts(scope.capture(True)))

    def test_selection_changes_only_discard_selection_bound_results(self):
        scope = desktop_model.DesktopScope()
        runtime = scope.capture()
        detail = scope.capture(True)
        scope.select()
        self.assertTrue(scope.accepts(runtime))
        self.assertFalse(scope.accepts(detail))


class DesktopWindow(unittest.TestCase):
    """The real window against a fixture runtime. Needs Tk and a display."""

    def test_self_test(self):
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("this interpreter has no Tk")
        if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
            self.skipTest("no display")
        from arc_cli import arc_desktop
        with tempfile.TemporaryDirectory() as t:
            report = Path(t) / "report.json"
            self.assertEqual(arc_desktop.self_test(report), 0)
            result = json.loads(report.read_text())
        self.assertFalse(result.pop("decision_sent"))
        self.assertTrue(all(result.values()), result)


if __name__ == "__main__":
    unittest.main()
