"""The capability audit and the builtin routing it checks."""
import unittest
from unittest.mock import patch

from arc_cli import capability_audit, runtime


class CapabilityAuditTests(unittest.TestCase):
    def test_report_is_current(self):
        self.assertEqual(capability_audit.main(["--check"]), 0)

    def test_every_declared_builtin_has_a_handler(self):
        unrouted = [r["id"] for r in capability_audit.audit()["rows"] if r["class"] == "builtin-unrouted"]
        self.assertEqual(unrouted, [])

    def test_counts_add_up(self):
        result = capability_audit.audit()
        self.assertEqual(sum(result["classes"].values()), result["commands"])
        self.assertEqual(sum(result["declared"].values()), result["commands"])

    def test_relation_add_reaches_the_library(self):
        # Regression: `library relation add` was declared operational but fell through to
        # "unknown builtin operation" because runtime.builtin never routed relation.* to the Library.
        with patch.object(runtime, "library_builtin", return_value={"ok": True}) as library:
            reg = runtime.Registry.__new__(runtime.Registry)
            reg.fingerprint = "test"
            self.assertEqual(runtime.builtin("relation.add", reg, ["REL-1", "a", "b", "depends_on"], None, {"id": "t"}), {"ok": True})
        library.assert_called_once_with("relation.add", ["REL-1", "a", "b", "depends_on"], "t", "test")

    def test_host_dependent_roots_are_classified(self):
        rows = capability_audit.audit()["rows"]
        host = [r for r in rows if r["class"] == "host-dependent"]
        self.assertTrue(host)
        self.assertTrue(all(r["provider"] == "process" for r in host))


if __name__ == "__main__":
    unittest.main()
