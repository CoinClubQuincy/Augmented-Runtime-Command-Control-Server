"""Explore Mode: simulated, isolated, and consistent with the README, registry and NetRunner."""
import ast
import json
import re
import unittest
from pathlib import Path

from arc_cli import explore_content as C
from arc_cli import explore_sim as S
from arc_cli.portfolio_graph import CATALOG, STAGES

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("explore_content.py", "explore_sim.py", "portfolio_explore.py")
ALLOWED_IMPORTS = {"__future__", "argparse", "tkinter", "tkinter.ttk"}
ALLOWED_RELATIVE = {"attribution", "explore_content", "explore_sim", "portfolio_graph"}
SHARED = {"graph", "end-condition", "evaluation", "approval", "receipt", "evidence", "simulated", "authority", "arc"}


def source(name):
    return (ROOT / "arc_cli" / name).read_text(encoding="utf-8")


class IsolationTests(unittest.TestCase):
    def test_imports_nothing_that_reaches_a_runtime_or_network(self):
        for name in MODULES:
            for node in ast.walk(ast.parse(source(name))):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name, ALLOWED_IMPORTS, f"{name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        modules = [node.module] if node.module else [a.name for a in node.names]
                        for module in modules:
                            self.assertIn(module, ALLOWED_RELATIVE, f"{name} imports .{module}")
                    else:
                        self.assertIn(node.module, ALLOWED_IMPORTS, f"{name} imports {node.module}")

    def test_performs_no_io(self):
        # Code identifiers only: explanations may name these things in their text.
        banned = {"open", "Path", "os", "subprocess", "socket", "urllib", "http", "sqlite3", "Store", "Client",
                  "chat", "Popen", "getenv", "system", "urlopen", "launch_local", "read_token", "new_token"}
        for name in MODULES:
            used = set()
            for node in ast.walk(ast.parse(source(name))):
                if isinstance(node, ast.Name):
                    used.add(node.id)
                elif isinstance(node, ast.Attribute):
                    used.add(node.attr)
            self.assertFalse(used & banned, f"{name} uses {used & banned}")

    def test_desktop_opens_explore_without_its_client(self):
        desktop = source("portfolio_desktop.py")
        self.assertIn("ttk.Button(top,text='Explore ARC',command=self.explore)", desktop)
        self.assertIn("open_window(self.root)", desktop)

    def test_explore_window_shows_attribution_and_simulated_label(self):
        text = source("portfolio_explore.py")
        self.assertIn("text=attribution.PHRASE", text)
        self.assertIn("attribution.URL", text)
        self.assertIn("Simulated · nothing here is real or sent anywhere", text)


class ContentTests(unittest.TestCase):
    def test_every_chapter_has_a_body_and_a_simple_introduction(self):
        window = source("portfolio_explore.py")
        for c in C.CHAPTERS:
            self.assertIn(f"def chapter_{c['id']}(self, area)", window)
            self.assertGreater(len(c["intro"]["simple"]), 20)

    def test_glossary_links_resolve(self):
        window = source("portfolio_explore.py")
        for group in re.findall(r"self\._terms\(area, \(([^)]*)\)\)", window):
            for tid in re.findall(r'"([^"]+)"', group):
                C.term(tid)
        with self.assertRaises(KeyError):
            C.term("nope")

    def test_depths_add_layers(self):
        text = C.term("graph")["text"]
        self.assertEqual([len(C.layers(text, d)) for d, *_ in C.DEPTHS], [1, 2, 3])

    def test_shared_vocabulary_matches_the_document(self):
        self.assertEqual({t["id"] for t in C.VOCABULARY if t["shared"]}, SHARED)
        doc = (ROOT / "docs" / "explore" / "VOCABULARY.md").read_text(encoding="utf-8")
        for t in C.VOCABULARY:
            self.assertIn(f"| {t['term']} | {t['text']['simple']} |", doc)

    def test_never_claims_more_than_the_readme(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for c in C.CAPABILITIES:
            self.assertIn(f"| {c['area']} | {c['contains']} | {c['open']} |", readme)
            self.assertTrue(c["evidence"])
            for e in c["evidence"]:
                self.assertIn(e, C.EVIDENCE)
            self.assertNotIn("live", c["evidence"])
            self.assertNotIn("simulated", c["evidence"])

    def test_sample_commands_are_real_registry_commands(self):
        registry = json.loads((ROOT / "arc_cli" / "registry.json").read_text(encoding="utf-8"))
        commands = {c["id"]: c for c in registry["commands"]}
        for cid, (effect, summary) in C.SAMPLE_COMMANDS.items():
            self.assertEqual((commands[cid]["effect"], commands[cid]["summary"]), (effect, summary), cid)
        for _request, cid in C.SAMPLE_REQUESTS:
            self.assertTrue(cid is None or cid in C.SAMPLE_COMMANDS)
        self.assertEqual(registry["models"]["default"]["max_effect"], dict((a[0], a[2]) for a in C.ACTORS)["default"])
        self.assertEqual(registry["models"]["human"]["max_effect"], dict((a[0], a[2]) for a in C.ACTORS)["human"])

    def test_effect_ladder_matches_policy(self):
        from arc_cli.policy import EFFECT_ORDER
        self.assertEqual([e[0] for e in C.EFFECTS], sorted(EFFECT_ORDER, key=EFFECT_ORDER.get))

    def test_orchestration_links_point_at_nodes(self):
        ids = {n[0] for n in C.ORCHESTRATION["nodes"]}
        self.assertEqual(ids, set(C.ORCHESTRATION["notes"]))
        for a, b in C.ORCHESTRATION["links"]:
            self.assertIn(a, ids)
            self.assertIn(b, ids)


class SimulationTests(unittest.TestCase):
    def test_every_fixture_graph_verifies_only_after_approval_and_an_independent_check(self):
        for name in CATALOG:
            frames = S.run_frames(name)
            last = frames[-1]
            self.assertEqual(last["status"], "verified", name)
            self.assertTrue(all(last["states"][s] == "done" for s in STAGES))
            nodes = [e["node"] for e in last["events"]]
            self.assertLess(nodes.index("authorized"), nodes.index("execute"))
            self.assertLess(nodes.index("execute"), nodes.index("verify"))
            self.assertTrue(S.chain_valid(last["events"]))

    def test_unapproved_runs_wait_and_change_nothing(self):
        last = S.run_frames("business", "unapproved")[-1]
        self.assertEqual(last["status"], "awaiting_approval")
        self.assertNotIn("execute", [e["node"] for e in last["events"]])

    def test_drift_and_bad_output_fail_instead_of_finishing(self):
        for name in CATALOG:
            drift = S.run_frames(name, "drift")[-1]
            self.assertEqual(drift["status"], "failed")
            self.assertEqual(drift["events"][-1]["payload"], {"reason": "plan or fixture drift"})
            bad = S.run_frames(name, "bad-output")[-1]
            self.assertEqual(bad["status"], "failed", name)
            self.assertIs(bad["events"][-1]["payload"]["verified"], False)

    def test_edited_receipt_breaks_the_chain(self):
        events = S.run_frames("workspace")[-1]["events"]
        for i in range(len(events)):
            self.assertFalse(S.chain_valid(S.tamper(events, i)))

    def test_approval_covers_only_the_exact_request(self):
        approved = {"command": "lifecycle.reboot", "target": "web-01", "requester": "operator"}
        self.assertTrue(S.approval_covers(approved, dict(approved)))
        self.assertFalse(S.approval_covers(approved, dict(approved, target="web-02")))

    def test_governance(self):
        self.assertEqual(S.govern("default", "mutate", True)[0], "refused")
        self.assertEqual(S.govern("approved", "mutate", False)[0], "allowed")
        self.assertEqual(S.govern("approved", "consequential", True)[0], "refused")
        self.assertEqual(S.govern("human", "destructive", False)[0], "needs-approval")
        self.assertEqual(S.govern("human", "destructive", True)[0], "allowed")

    def test_artifacts_and_requests(self):
        for stage in S.ARTIFACT_STAGES[:-1]:
            self.assertFalse(S.may_run_artifact(stage, True)[0])
        self.assertFalse(S.may_run_artifact("qualified", False)[0])
        self.assertTrue(S.may_run_artifact("qualified", True)[0])
        self.assertIsNone(S.match_request("Write me a poem about servers"))
        self.assertEqual(S.match_request("Clean up old backups")[1], "destructive")


if __name__ == "__main__":
    unittest.main()
