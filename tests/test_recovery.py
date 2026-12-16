"""Recovery backups never carry a signing key that lives in the key service."""
import tempfile
import unittest
from pathlib import Path

from arc_cli.keyservice import KeyService
from arc_cli.library import LibraryStore
from arc_cli.recovery import backup_and_restore, key_fingerprint
from tests.test_keyservice import MemoryProtector


class BackupAndRestoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "library.sqlite3"

    def files_under(self, path):
        return b"".join(p.read_bytes() for p in path.rglob("*") if p.is_file())

    def test_key_service_store_backs_up_the_database_only(self):
        keys = KeyService.init(self.root / "keys", _protector=MemoryProtector())
        store = LibraryStore(str(self.db), keys=keys)
        self.addCleanup(store.close)
        backup, restore = backup_and_restore(store, self.root / "backup", self.root / "scratch")
        self.assertEqual(backup["key_source"], "key-service:library-signing-key")
        self.assertFalse(list((self.root / "backup").glob("*signing-key*")))
        self.assertNotIn(store._key, self.files_under(self.root / "backup"))
        self.assertEqual(backup["key_fingerprint"], key_fingerprint(store._key))
        self.assertTrue(restore["chain"]["valid"])
        self.assertTrue(all(restore["parity"].values()), restore["parity"])
        self.assertTrue(restore["scratch_cleaned"])

    def test_legacy_file_store_still_restores_and_says_so(self):
        store = LibraryStore(str(self.db))
        self.addCleanup(store.close)
        backup, restore = backup_and_restore(store, self.root / "backup", self.root / "scratch")
        self.assertTrue(backup["key_source"].startswith("file"))
        self.assertTrue(all(restore["parity"].values()))

    def test_fingerprint_does_not_reveal_the_key(self):
        key = b"k" * 32
        self.assertNotIn(key.hex(), key_fingerprint(key))
        self.assertNotEqual(key_fingerprint(key), key_fingerprint(b"j" * 32))


if __name__ == "__main__":
    unittest.main()
