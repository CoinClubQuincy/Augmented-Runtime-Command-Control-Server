"""Event and confrontation logs are owner-only, scrubbed, and never follow a planted symlink."""
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arc_cli import policy, runtime
from arc_cli.privlog import append_jsonl, error_text

SECRET = "ghp_" + "a1B2" * 9


@unittest.skipUnless(os.name == "posix", "POSIX modes")
class PrivateLogTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)

    def test_new_log_and_folder_are_owner_only(self):
        log = self.dir / "new" / "events.jsonl"
        self.assertTrue(append_jsonl(log, {"event": "x"}))
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(log.parent.stat().st_mode), 0o700)

    def test_existing_world_readable_log_is_tightened(self):
        log = self.dir / "events.jsonl"
        log.write_text("")
        os.chmod(log, 0o644)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts an existing world-readable log is tightened
        append_jsonl(log, {"event": "x"})
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)

    def test_symlink_is_not_followed(self):
        target = self.dir / "elsewhere"
        target.write_text("")
        link = self.dir / "events.jsonl"
        link.symlink_to(target)
        self.assertFalse(append_jsonl(link, {"event": "x"}))
        self.assertEqual(target.read_text(), "")

    def test_records_are_scrubbed(self):
        log = self.dir / "events.jsonl"
        append_jsonl(log, {"error": f"push failed with token {SECRET}", "password": "hunter2hunter2"})
        text = log.read_text()
        self.assertNotIn(SECRET, text)
        self.assertNotIn("hunter2hunter2", text)

    def test_timeout_text_carries_no_arguments(self):
        exc = subprocess.TimeoutExpired(["/usr/bin/tool", "--token", SECRET], 4)
        text = error_text(exc)
        self.assertEqual(text, "tool timed out after 4s")
        self.assertNotIn(SECRET, error_text(subprocess.CalledProcessError(1, ["tool", SECRET])))

    def test_runtime_and_policy_logs_use_the_private_writer(self):
        events, confront = self.dir / "cli-events.jsonl", self.dir / "confrontations.jsonl"
        with mock.patch.dict(os.environ, {"ARC_CLI_EVENTS": str(events), "ARC_CONFRONT_LOG": str(confront)}):
            runtime.audit_event({"event": "t", "error": f"bad {SECRET}"})
            cmd = mock.Mock(id="file.show", effect="observe")
            policy._confront({"id": "agent:x", "role": "worker"}, cmd, f"denied {SECRET}")
        for log in (events, confront):
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600, log)
            self.assertNotIn(SECRET, log.read_text(), log)
            for line in log.read_text().splitlines():
                json.loads(line)



@unittest.skipUnless(os.name == "posix", "POSIX modes")
class PrivateReadTests(unittest.TestCase):
    """Credential readers check the open descriptor, so a swapped-in symlink is never read."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.secret = self.dir / "secret"
        self.secret.write_text("x" * 40)
        os.chmod(self.secret, 0o600)

    def test_symlinked_credentials_are_refused_everywhere(self):
        from arc_cli import cli, portfolio_api
        from arc_cli.privfile import read_private_bytes
        link = self.dir / "link"
        link.symlink_to(self.secret)
        for reader in (cli._read_session_file, portfolio_api.read_token, read_private_bytes):
            with self.assertRaises((OSError, ValueError), msg=reader):
                reader(str(link))

    def test_group_readable_credentials_are_refused(self):
        from arc_cli import cli, portfolio_api
        os.chmod(self.secret, 0o640)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts group-readable credentials are refused
        for reader in (cli._read_session_file, portfolio_api.read_token):
            with self.assertRaises(ValueError, msg=reader):
                reader(str(self.secret))

    def test_owner_only_file_is_read(self):
        from arc_cli import portfolio_api
        self.assertEqual(portfolio_api.read_token(str(self.secret)), "x" * 40)

    def test_library_refuses_a_symlinked_signing_key(self):
        from arc_cli.library import LibrarySigningKeyError, LibraryStore
        db = self.dir / "library.sqlite3"
        LibraryStore(str(db)).close()
        key = db.with_suffix(".signing-key")
        real = self.dir / "planted"
        real.write_bytes(key.read_bytes())
        os.chmod(real, 0o600)
        key.unlink()
        key.symlink_to(real)
        with self.assertRaises(LibrarySigningKeyError):
            LibraryStore(str(db))


if __name__ == "__main__":
    unittest.main()
