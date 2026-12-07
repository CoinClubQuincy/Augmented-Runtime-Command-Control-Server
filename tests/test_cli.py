import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from unittest.mock import patch

from arc_cli.cli import main
from arc_cli.registry import Registry
from arc_cli.runtime import identity
import arc_cli.runtime as runtime_mod
from arc_cli.state import LockConflict, StateStore
from arc_cli import aws_graph


class RegistryTests(unittest.TestCase):
    def test_registry_is_valid(self):
        reg = Registry.load()
        self.assertEqual([], reg.errors())
        self.assertGreaterEqual(len(reg.commands), 300)
        self.assertGreaterEqual(len(reg.surface_classes), 50)

    def test_safety_is_leaf_specific(self):
        reg = Registry.load()
        self.assertEqual("observe", reg.by_id["vm.list"].effect)
        self.assertEqual("destructive", reg.by_id["vm.destroy"].effect)

    def test_two_views_share_command_identity(self):
        reg = Registry.load()
        arc, _ = reg.match(["junior", "status"], "arc")
        jr, _ = reg.match(["junior", "status"], "jr")
        self.assertEqual(arc.id, jr.id)

    def test_every_audited_subsystem_is_covered(self):
        from arc_cli.runtime import coverage_report
        report = coverage_report(Registry.load())
        self.assertGreaterEqual(report["documented"], 18)
        self.assertEqual([], report["uncovered"])

    def test_every_surface_has_a_registered_inspection_route(self):
        reg = Registry.load()
        for surface in reg.surface_classes:
            routes = [reg.by_id[item] for item in surface["routes"]]
            self.assertTrue(any(cmd.effect == "observe" and cmd.maturity != "planned" for cmd in routes),
                            surface["id"])

    def test_no_arbitrary_execution_escape_hatch(self):
        reg = Registry.load()
        forbidden = {"shell", "exec", "sql", "ssh"}
        for cmd in reg.commands:
            self.assertFalse(set(cmd.words) == {"shell"}, cmd.id)
            self.assertFalse(cmd.path in forbidden, cmd.id)

    def test_aws_graph_operations_are_fixed_reads(self):
        forbidden = {"create", "put", "update", "delete", "remove", "start", "stop", "terminate", "invoke"}
        self.assertGreaterEqual(len(aws_graph.OPERATIONS), 25)
        for name, argv in aws_graph.OPERATIONS.items():
            self.assertFalse(set(argv) & forbidden, name)

    def test_aws_graph_routes_are_governed(self):
        reg = Registry.load()
        aws_routes = [cmd for cmd in reg.commands if cmd.id.startswith("aws.")]
        self.assertGreaterEqual(len(aws_routes), 25)
        self.assertTrue(all(cmd.effect == "observe" and cmd.provider == "process" for cmd in aws_routes))
        self.assertTrue(all(cmd.raw["argv"][0] == "{arc_bin}/arc-aws" for cmd in aws_routes))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Test roster: the synthetic actors these unit tests use are marked sovereign so the
        # OUTER governance gate (register-with-Junior + hold-a-seat) steps aside and the tests
        # can still exercise the INNER gate mechanics (seat matching, bound approval). Real
        # governance stays strict for every non-listed actor — see test_governance_* below.
        self.roster_path = self.temp.name + "/actors.json"
        Path(self.roster_path).write_text(json.dumps({
            "schema": "arc.actor-roster/v1",
            "sovereign": ["human:q", "root", "pilot:test", "pilot:forged", "worker:7",
                          "copilot:junior-test", "pilot:requester", "pilot:approver"],
            "actors": []}), encoding="utf-8")

    def run_cli(self, surface, argv, *, verbose=False):
        out, err = StringIO(), StringIO()
        env = {"ARC_CLI_EVENTS": self.temp.name + "/events.jsonl",
               "ARC_CONFRONT_LOG": self.temp.name + "/confrontations.jsonl",
               "ARC_CLI_STATE": self.temp.name + "/state.sqlite3",
               "ARC_SESSION_DIR": self.temp.name + "/sessions",
               "ARC_ACTOR_ROSTER": self.roster_path,
               "ARC_ACTOR": os.environ.get("ARC_ACTOR", "human:q"),
               "ARC_ROLE": os.environ.get("ARC_ROLE", "command"),
               "ARC_TRUST_ENV_IDENTITY": "1"}
        with patch.dict(os.environ, env), \
                patch("arc_cli.runtime._command_account", return_value=runtime_mod._os_account()):
            with redirect_stdout(out), redirect_stderr(err):
                rc = main(surface, [*argv, *(["--verbose"] if verbose else [])])
        return rc, out.getvalue(), err.getvalue()

    def test_validate_json(self):
        rc, out, _ = self.run_cli("arc", ["--json", "command", "validate"])
        self.assertEqual(0, rc)
        doc = json.loads(out)
        self.assertTrue(doc["valid"])

    def test_verbose_json_retains_governance_envelope(self):
        rc, out, _ = self.run_cli("arc", ["--json", "command", "validate"], verbose=True)
        self.assertEqual(0, rc)
        doc = json.loads(out)
        self.assertEqual("completed", doc["state"])
        self.assertTrue(doc["data"]["valid"])

    def test_jr_alias_uses_shared_registry(self):
        rc, out, _ = self.run_cli("jr", ["--json", "--dry-run", "status"], verbose=True)
        self.assertEqual(0, rc)
        self.assertEqual("junior.status", json.loads(out)["command_id"])

    def test_destructive_requires_approval(self):
        rc, out, err = self.run_cli("arc", ["--json", "vm", "destroy", "x"])
        self.assertEqual(4, rc)
        self.assertEqual("approval-required", json.loads(out)["state"])

    def test_destructive_dry_run_does_not_execute(self):
        rc, out, _ = self.run_cli("arc", ["--json", "--dry-run", "vm", "destroy", "x"], verbose=True)
        self.assertEqual(0, rc)
        doc = json.loads(out)
        self.assertEqual("dry-run", doc["state"])
        self.assertTrue(doc["data"]["would_execute"])

    def test_unknown_command_fails(self):
        rc, _, err = self.run_cli("arc", ["definitely", "unknown"])
        self.assertEqual(2, rc)
        self.assertIn("unknown command", err)

    def test_registered_target_rejects_option_injection(self):
        rc, out, _ = self.run_cli("arc", ["--json", "service", "status", "--all"])
        self.assertEqual(7, rc)
        self.assertIn("input contract", json.loads(out)["error"])

    def test_registered_file_root_rejects_escape(self):
        reg = json.loads(Path("arc_cli/registry.json").read_text(encoding="utf-8"))
        reg["roots"] = [{"id": "test", "path": self.temp.name, "mode": "read", "deny": [".env"]}]
        registry_path = self.temp.name + "/registry.json"
        with open(registry_path, "w", encoding="utf-8") as handle:
            json.dump(reg, handle)
        with patch.dict(os.environ, {"ARC_REGISTRY": registry_path}):
            rc, out, _ = self.run_cli("arc", ["--json", "file", "show", "test", "../outside"])
        self.assertEqual(4, rc)
        self.assertIn("escapes registered root", json.loads(out)["error"])

    def test_repository_task_is_exact_and_dry_runnable(self):
        root = Path(self.temp.name) / "repo"
        root.mkdir()
        (root / "package.json").write_text(json.dumps({"scripts": {"test": "echo ok"}}), encoding="utf-8")
        reg = json.loads(Path("arc_cli/registry.json").read_text(encoding="utf-8"))
        reg["repositories"] = [{"id": "testrepo", "root": str(root), "manager": "npm"}]
        registry_path = self.temp.name + "/registry.json"
        with open(registry_path, "w", encoding="utf-8") as handle:
            json.dump(reg, handle)
        with patch.dict(os.environ, {"ARC_REGISTRY": registry_path}):
            rc, out, _ = self.run_cli("arc", ["--json", "--dry-run", "repo", "task", "check",
                                                   "testrepo", "package.json", "test"])
        self.assertEqual(0, rc)
        data = json.loads(out)
        self.assertEqual("npm", data["argv"][0])
        self.assertEqual("test", data["argv"][-1])

    def test_transfer_status_is_machine_readable(self):
        rc, out, _ = self.run_cli("arc", ["--json", "transfer", "status"])
        self.assertEqual(0, rc)
        data = json.loads(out)
        self.assertTrue(data["read_only_front_ready"])
        self.assertFalse(data["exclusive_write_front_ready"])

    def test_intent_plan_resolves_model_sufficiency(self):
        rc, out, _ = self.run_cli("arc", ["--json", "intent", "plan", "list virtual machines"])
        self.assertEqual(0, rc)
        plan = json.loads(out)
        self.assertEqual("vm.list", plan["selected"]["command_id"])
        self.assertTrue(plan["selected"]["model_sufficient_autonomously"])

    def test_unknown_model_fails_closed_for_autonomous_record(self):
        with patch.dict(os.environ, {"ARC_ROLE": "pilot", "ARC_ACTOR": "pilot:test"}):
            rc, out, _ = self.run_cli(
                "arc", ["--json", "--autonomous", "--model", "unregistered", "approval", "request", "vm.list"]
            )
        self.assertEqual(4, rc)
        self.assertEqual("unauthorized", json.loads(out)["state"])

    def test_role_assertion_is_ignored_without_trusted_identity_channel(self):
        me = runtime_mod._os_account()
        with patch.dict(os.environ, {"ARC_ACTOR": "pilot:forged", "ARC_ROLE": "pilot"}, clear=True), \
                patch("arc_cli.runtime._command_account", return_value=me):
            actor = identity()
        self.assertEqual(f"human:{me}", actor["id"])
        self.assertEqual("command", actor["role"])

    def test_user_variable_cannot_claim_the_command_role(self):
        me = runtime_mod._os_account()
        with patch.dict(os.environ, {"USER": "sovereign", "LOGNAME": "sovereign"}, clear=True), \
                patch("arc_cli.runtime._command_account", return_value="sovereign"):
            actor = identity()
        self.assertEqual(f"human:{me}", actor["id"])
        self.assertEqual("human", actor["role"])

    def test_trusted_identity_channel_is_ignored_for_other_accounts(self):
        env = {"ARC_TRUST_ENV_IDENTITY": "1", "ARC_ACTOR": "human:forged", "ARC_ROLE": "command"}
        with patch.dict(os.environ, env, clear=True), \
                patch("arc_cli.runtime._command_account", return_value="someone-else"):
            actor = identity()
        self.assertEqual("human", actor["role"])

    def test_no_command_account_without_root_owned_file(self):
        with patch("arc_cli.runtime.COMMAND_ACCOUNT_FILE", Path(self.temp.name) / "command-account"):
            (Path(self.temp.name) / "command-account").write_text(runtime_mod._os_account())
            self.assertIsNone(runtime_mod._command_account())  # owned by the test user, not root

    def test_file_search_never_reads_secret_names_below_the_base(self):
        root = Path(self.temp.name) / "root"; (root / "secrets").mkdir(parents=True)
        (root / "secrets" / "token.txt").write_text("needle in secrets")
        (root / "nightly.session").write_text("needle in session")
        (root / "plain.txt").write_text("needle in plain")
        (root / "link.txt").symlink_to(root / "secrets" / "token.txt")
        reg = type("R", (), {"roots": [{"id": "r", "path": str(root), "deny": []}]})()
        found = runtime_mod.file_operation("file.search", reg, ["r", "needle"])
        paths = {m["path"] for m in found["matches"]}
        self.assertEqual({"plain.txt"}, paths)
        with self.assertRaises(PermissionError):
            runtime_mod.file_operation("file.show", reg, ["r", "nightly.session"])

    def test_worker_requires_matching_live_seat(self):
        base = {"ARC_ACTOR": "worker:7", "ARC_ROLE": "worker", "ARC_SEAT": ""}
        with patch.dict(os.environ, base):
            rc, out, _ = self.run_cli("arc", ["--json", "--dry-run", "work", "claim", "WO-7"], verbose=True)
        self.assertEqual(4, rc)
        self.assertIn("worker seat", json.loads(out)["error"])
        with patch.dict(os.environ, {**base, "ARC_SEAT": "worker"}):
            rc, out, _ = self.run_cli("arc", ["--json", "--dry-run", "work", "claim", "WO-7"], verbose=True)
        self.assertEqual(0, rc)
        self.assertEqual("dry-run", json.loads(out)["state"])

    def test_bounded_session_resolves_role_and_revokes(self):
        rc, out, _ = self.run_cli(
            "arc", ["--json", "identity", "session", "issue", "copilot:junior-test", "copilot", "1"]
        )
        self.assertEqual(0, rc)
        issued = json.loads(out)
        credential_file = Path(issued["credential_file"])
        self.assertEqual(0, credential_file.stat().st_mode & 0o077)
        token = credential_file.read_text(encoding="utf-8").strip()
        with sqlite3.connect(self.temp.name + "/state.sqlite3") as db:
            stored = " ".join(row[0] for row in db.execute("SELECT result_json FROM requests"))
        self.assertNotIn(token, stored)
        with patch.dict(os.environ, {"ARC_ACTOR": "pilot:forged", "ARC_ROLE": "pilot"}):
            rc, out, _ = self.run_cli("arc", ["--json", "--session-file", str(credential_file), "identity", "show"])
        self.assertEqual(0, rc)
        actor = json.loads(out)
        self.assertEqual("copilot:junior-test", actor["id"])
        self.assertEqual("copilot", actor["role"])
        rc, _, _ = self.run_cli("arc", ["--json", "identity", "session", "revoke", issued["session_id"]])
        self.assertEqual(0, rc)
        rc, out, _ = self.run_cli("arc", ["--json", "--session-file", str(credential_file), "identity", "show"])
        self.assertEqual(4, rc)
        self.assertIn("revoked", json.loads(out)["error"])

    def test_session_token_is_never_accepted_on_the_command_line(self):
        for argv in (["--session", "tok-value-123", "identity", "show"], ["--session=tok-value-123", "identity", "show"]):
            rc, out, err = self.run_cli("arc", ["--json", *argv])
            self.assertEqual(2, rc, argv)
            self.assertIn("--session-file", err)
            self.assertNotIn("tok-value-123", out + err)

    def test_session_delivery_reuses_secure_existing_directory(self):
        sessions = Path(self.temp.name) / "sessions"
        sessions.mkdir(mode=0o700)
        rc, out, _ = self.run_cli(
            "arc", ["--json", "identity", "session", "issue", "copilot:junior-test", "copilot", "1"]
        )
        self.assertEqual(0, rc)
        self.assertTrue(Path(json.loads(out)["credential_file"]).is_file())

    def test_governance_no_seat_no_access(self):
        # The founder's rule, as a regression guard. Roster here registers ai:codex-1 (worker),
        # leaves ai:stranger unregistered; neither is sovereign.
        Path(self.roster_path).write_text(json.dumps({
            "sovereign": ["human:q", "root"],
            "actors": [{"id": "ai:codex-1", "role": "worker",
                        "seats_allowed": ["worker-1"], "status": "active"}]}), encoding="utf-8")
        # 1. Unregistered actor doing a governed action → confronted + denied.
        with patch.dict(os.environ, {"ARC_ACTOR": "ai:stranger", "ARC_ROLE": "worker"}):
            rc, out, _ = self.run_cli("arc", ["--json", "finding", "create", "x", "y"], verbose=True)
        self.assertEqual(4, rc)
        self.assertIn("UNGOVERNED ACTOR", json.loads(out)["error"])
        # 2. Observe stays open even to a stranger (orientation before a seat).
        with patch.dict(os.environ, {"ARC_ACTOR": "ai:stranger", "ARC_ROLE": "worker"}):
            rc, _, _ = self.run_cli("arc", ["--json", "command", "list"])
        self.assertEqual(0, rc)
        # 3. Registered but seatless → denied with the seat instruction.
        with patch.dict(os.environ, {"ARC_ACTOR": "ai:codex-1", "ARC_ROLE": "worker", "ARC_SEAT": ""}):
            rc, out, _ = self.run_cli("arc", ["--json", "finding", "create", "x", "y"], verbose=True)
        self.assertEqual(4, rc)
        self.assertIn("NO SEAT", json.loads(out)["error"])
        # 4. Registered + holding a seat → passes governance (dry-run a mutate).
        with patch.dict(os.environ, {"ARC_ACTOR": "ai:codex-1", "ARC_ROLE": "worker", "ARC_SEAT": "worker-1"}):
            rc, out, _ = self.run_cli("arc", ["--json", "--dry-run", "finding", "create", "x", "y"], verbose=True)
        self.assertNotIn(rc, (4,))  # not blocked by governance

    def test_transactional_resource_lock_conflicts(self):
        store = StateStore(self.temp.name + "/locks.sqlite3")
        self.addCleanup(store.close)
        store.acquire_lock("compute:test-vm", "REQ-one", "pilot:one", 60)
        with self.assertRaises(LockConflict):
            store.acquire_lock("compute:test-vm", "REQ-two", "pilot:two", 60)
        store.release_lock("compute:test-vm", "REQ-one")
        store.acquire_lock("compute:test-vm", "REQ-two", "pilot:two", 60)

    def test_bound_approval_is_exact_and_single_use(self):
        reg = json.loads(Path("arc_cli/registry.json").read_text(encoding="utf-8"))
        for command in reg["commands"]:
            if command["id"] == "vm.destroy":
                command["argv"] = ["true"]
        registry_path = self.temp.name + "/registry.json"
        with open(registry_path, "w", encoding="utf-8") as handle:
            json.dump(reg, handle)
        common = {"ARC_REGISTRY": registry_path, "ARC_MODEL": "bureauify-coder"}
        with patch.dict(os.environ, {**common, "ARC_ACTOR": "pilot:requester", "ARC_ROLE": "pilot"}):
            rc, out, _ = self.run_cli("arc", ["--json", "approval", "request", "vm.destroy", "test-vm"])
        self.assertEqual(0, rc)
        approval_id = json.loads(out)["approval_id"]
        with patch.dict(os.environ, {**common, "ARC_ACTOR": "pilot:approver", "ARC_ROLE": "pilot"}):
            rc, _, _ = self.run_cli("arc", ["--json", "approval", "approve", approval_id, "reviewed"])
        self.assertEqual(0, rc)
        with patch.dict(os.environ, {**common, "ARC_ACTOR": "pilot:requester", "ARC_ROLE": "pilot"}):
            rc, out, _ = self.run_cli("arc", ["--json", "--approval", approval_id, "vm", "destroy", "test-vm"], verbose=True)
            again, second, _ = self.run_cli("arc", ["--json", "--approval", approval_id, "vm", "destroy", "test-vm"], verbose=True)
        self.assertEqual(0, rc)
        self.assertEqual("completed", json.loads(out)["state"])
        self.assertEqual(4, again)
        self.assertIn("consumed", json.loads(second)["error"])


if __name__ == "__main__":
    unittest.main()
