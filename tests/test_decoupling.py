"""The public ARC registry and runtime are institution-neutral.

These regression tests lock in the ARC/institution decoupling: the shipped registry
must contain no institutional ("bureau*ify" / "lea*dr") markers, the default model is
the generic ``arc-coder``, and ``ARC_REGISTRY`` loads a COMPLETE REPLACEMENT registry
(never a merge/overlay). Forbidden markers are assembled at runtime so the repository
itself keeps literal zero residue of those tokens.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arc_cli import runtime
from arc_cli.registry import Registry

# assembled so a plain source grep for the whole word still returns nothing
MARKERS = ("bureau" + "ify", "lea" + "dr")
REG_PATH = Path("arc_cli/registry.json")


class DecouplingTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(REG_PATH.read_text(encoding="utf-8"))

    def test_registry_has_no_institutional_markers(self):
        blob = json.dumps(self.data).lower()
        for marker in MARKERS:
            self.assertNotIn(marker, blob, f"public registry still references {marker!r}")

    def test_registry_is_structurally_valid(self):
        self.assertEqual([], Registry(self.data).errors())

    def test_default_model_is_generic_and_resolves(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ARC_MODEL", None)
            self.assertEqual("arc-coder", runtime.model_identity())
        reg = Registry(self.data)
        profile = reg.model_profile("arc-coder")
        self.assertEqual("arc-coder", profile["name"])          # exact, not the fail-closed default
        self.assertEqual("mutate", profile["max_effect"])       # retains its authority bound

    def test_product_default_path_is_generic(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ARC_PRODUCT", None)
            os.environ["HOME"] = "/home/example"
            self.assertEqual("/home/example/repos/app", runtime.expand("{product}"))

    def test_arc_registry_loads_a_complete_replacement(self):
        """ARC_REGISTRY must replace the registry wholesale, not overlay the default."""
        minimal = {"schema": "arc.registry/v3",
                   "commands": [{"id": "only.one", "path": "only one", "summary": "sole command",
                                 "domain": "system", "provider": "builtin", "effect": "observe"}]}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "replacement.json"
            p.write_text(json.dumps(minimal), encoding="utf-8")
            reg = Registry.load(str(p))
        ids = {c.id for c in reg.commands}
        self.assertEqual({"only.one"}, ids)                     # ONLY the replacement's command
        self.assertNotIn("forge.publish", ids)                  # default registry is NOT merged in
        self.assertLess(len(reg.commands), 10)


if __name__ == "__main__":
    unittest.main()
