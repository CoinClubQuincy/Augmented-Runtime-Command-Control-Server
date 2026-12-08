"""ARC Desktop keeps runtime tokens sealed in its own vault, per runtime and per role."""
import os
import tempfile
import unittest
from pathlib import Path

from arc_cli.desktop_credentials import CredentialError, DesktopCredentials
from tests.test_keyservice import MemoryProtector

TOKEN = "arc1.tk-0123456789abcdef." + "C" * 43
OTHER = "arc1.tk-fedcba9876543210." + "D" * 43
RUNTIME = "http://127.0.0.1:8771"


class DesktopCredentialTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.protector = MemoryProtector()
        self.creds = DesktopCredentials(self.dir, self.protector)

    def test_token_is_sealed_never_written_in_plain_text(self):
        self.creds.save(RUNTIME, "session", TOKEN)
        self.assertEqual(self.creds.source(RUNTIME, "session")(), TOKEN)
        for path in self.dir.rglob("*"):
            if path.is_file():
                self.assertNotIn(TOKEN.split(".")[-1].encode(), path.read_bytes(), path)

    def test_roles_and_runtimes_are_kept_apart(self):
        self.creds.save(RUNTIME, "session", TOKEN)
        self.assertFalse(self.creds.has(RUNTIME, "decide"))
        self.assertFalse(self.creds.has("https://arc.example", "session"))
        with self.assertRaises(CredentialError):
            self.creds.source(RUNTIME, "decide")()

    def test_only_bearer_tokens_are_accepted(self):
        for bad in ("hunter2", "my password is long enough to pass", "x" * 600, TOKEN + "\nmore", ""):
            with self.assertRaises(CredentialError):
                self.creds.save(RUNTIME, "session", bad)
        with self.assertRaises(CredentialError):
            self.creds.save(RUNTIME, "admin", TOKEN)
        with self.assertRaises(Exception):
            self.creds.save("http://example.com", "session", TOKEN)  # unsafe transport is refused too

    def test_a_ledger_issued_bearer_is_accepted(self):
        ledger = "Zk9" + "q" * 40  # the live server's ledger issues opaque bearers, not arc1 tokens
        self.creds.save(RUNTIME, "session", ledger)
        self.assertEqual(self.creds.source(RUNTIME, "session")(), ledger)

    def test_replacing_and_forgetting(self):
        self.creds.save(RUNTIME, "session", TOKEN)
        self.creds.save(RUNTIME, "session", OTHER)
        self.assertEqual(self.creds.source(RUNTIME, "session")(), OTHER)
        self.creds.forget(RUNTIME, "session")
        self.assertFalse(self.creds.has(RUNTIME, "session"))
        self.assertTrue(self.protector.destroyed)

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_vault_is_owner_only(self):
        self.assertEqual((self.dir / "keys").stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
