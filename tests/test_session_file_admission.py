"""Synthetic credential-file admission tests; no real credentials."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from arc_cli.cli import _read_session_file


@unittest.skipUnless(all(hasattr(os, name) for name in
                         ("getuid", "O_NOFOLLOW", "O_NONBLOCK")),
                     "POSIX descriptor security required")
class SessionFileAdmissionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "synthetic-session"
        self.path.write_bytes(b"synthetic.session\n")
        self.path.chmod(0o600)

    def test_owner_only_file_is_read(self):
        self.assertEqual(_read_session_file(str(self.path)), "synthetic.session")

    def test_public_mode_is_refused(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            _read_session_file(str(self.path))

    def test_symlink_is_refused(self):
        alias = self.path.with_name("alias")
        alias.symlink_to(self.path)
        with self.assertRaises(ValueError):
            _read_session_file(str(alias))

    def test_fifo_is_refused_without_waiting_for_writer(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO unavailable")
        fifo = self.path.with_name("fifo")
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            _read_session_file(str(fifo))

    def test_size_and_content_are_bounded(self):
        for raw in (b"x" * 4097, b"", b"a\nb", b"a\x00b", b"\xff"):
            with self.subTest(length=len(raw)):
                self.path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    _read_session_file(str(self.path))

    def test_descriptor_is_authoritative_not_second_path_lookup(self):
        replacement = self.path.with_name("replacement")
        replacement.write_bytes(b"other.synthetic\n")
        replacement.chmod(0o600)
        actual_fstat = os.fstat
        replaced = False

        def substitute_after_open(fd):
            nonlocal replaced
            info = actual_fstat(fd)
            if not replaced:
                replaced = True
                os.replace(replacement, self.path)
            return info

        with patch("arc_cli.cli.os.fstat", side_effect=substitute_after_open):
            self.assertEqual(_read_session_file(str(self.path)), "synthetic.session")
        self.assertTrue(replaced)
        self.assertEqual(self.path.read_text(), "other.synthetic\n")


if __name__ == "__main__":
    unittest.main()
