"""Filesystem-provider boundary checks using only synthetic temporary files."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, mock_open
from arc_cli.runtime import file_operation, _text_file


class FileProviderBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "root"
        self.root.mkdir()
        self.reg = SimpleNamespace(roots=[{"id": "fixture", "path": str(self.root),
                                          "deny": ["private", "*.token"]}])
        (self.root / "allowed.txt").write_text("needle in allowed file", encoding="utf-8")
        (self.root / "private").mkdir()
        (self.root / "private" / "hidden.txt").write_text("needle hidden", encoding="utf-8")
        (self.root / "credential.token").write_text("needle hidden", encoding="utf-8")
        self.outside = Path(temp.name) / "outside.txt"
        self.outside.write_text("needle outside", encoding="utf-8")

    def test_search_query_is_not_interpreted_as_path(self):
        result = file_operation("file.search", self.reg, ["fixture", "needle in allowed"])
        self.assertEqual([m["path"] for m in result["matches"]], ["allowed.txt"])

    def test_protected_paths_are_not_listed_or_searched(self):
        result = file_operation("file.list", self.reg, ["fixture"])
        self.assertEqual([r["name"] for r in result["entries"]], ["allowed.txt"])
        result = file_operation("file.search", self.reg, ["fixture", "needle"])
        self.assertEqual([m["path"] for m in result["matches"]], ["allowed.txt"])
        with self.assertRaises(PermissionError):
            file_operation("file.search", self.reg, ["fixture", "needle", "private"])

    def test_symlink_aliases_cannot_bypass_root_or_deny_rules(self):
        try:
            (self.root / "outside-link").symlink_to(self.outside)
            (self.root / "hidden-link").symlink_to(self.root / "private", target_is_directory=True)
            (self.root / "private" / "public-link").symlink_to(self.root / "allowed.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        result = file_operation("file.search", self.reg, ["fixture", "needle"])
        self.assertEqual([m["path"] for m in result["matches"]], ["allowed.txt"])
        for name in ("outside-link", "hidden-link/hidden.txt", "private/public-link"):
            with self.assertRaises(PermissionError):
                file_operation("file.show", self.reg, ["fixture", name])

    def test_absolute_and_parent_paths_are_rejected(self):
        for name in (str(self.root / "allowed.txt"), "../outside.txt", "private/../allowed.txt"):
            with self.assertRaises(PermissionError):
                file_operation("file.show", self.reg, ["fixture", name])

    def test_reader_requests_only_limit_plus_one_bytes(self):
        opened = mock_open(read_data=b"123456")
        with patch.object(Path, "open", opened):
            with self.assertRaises(ValueError):
                _text_file(self.root / "allowed.txt", limit=5)
        opened().read.assert_called_once_with(6)


if __name__ == "__main__":
    unittest.main()
