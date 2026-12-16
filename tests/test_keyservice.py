import io
import hashlib
import json
import os
import secrets
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arc_cli import keyservice
from arc_cli.keyservice import KeyService, KeyServiceError, Protector
from arc_cli.library import LibrarySigningKeyError, LibraryStore


class MemoryProtector(Protector):
    """Test double: holds values in memory and gives the vault only an opaque handle."""
    name = "test-memory"
    protection = "test"

    def __init__(self):
        super().__init__("test", {})
        self.held: dict[bytes, tuple[str, bytes]] = {}
        self.destroyed: list[str] = []

    def seal(self, ref, value):
        handle = secrets.token_bytes(16)
        self.held[handle] = (ref, value)
        return handle

    def unseal(self, ref, blob):
        held_ref, value = self.held[blob]
        if held_ref != ref:
            raise KeyServiceError("sealed for another reference")
        return value

    def destroy(self, ref, blob):
        self.held.pop(blob, None)
        self.destroyed.append(ref)


class KeyServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "keys"
        self.protector = MemoryProtector()
        self.svc = KeyService.init(self.root, _protector=self.protector, actor="test")

    def reopen(self):
        return KeyService(self.root, self.protector)

    def vault_bytes(self) -> bytes:
        return b"".join(p.read_bytes() for p in self.root.rglob("*") if p.is_file())

    def test_vault_is_owner_only(self):
        if os.name != "posix":
            self.skipTest("POSIX permissions")
        self.assertEqual(0o700, stat.S_IMODE(self.root.stat().st_mode))
        self.svc.put("api-token", b"value-1234567890")
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertEqual(0, path.stat().st_mode & 0o077, path.name)

    def test_values_never_reach_the_vault_or_audit(self):
        value = secrets.token_bytes(32)
        self.svc.put("library-signing-key", value, "signatures")
        self.assertEqual(value, self.reopen().get("library-signing-key"))
        data = self.vault_bytes()
        for form in (value, value.hex().encode(), __import__("base64").b64encode(value)):
            self.assertNotIn(form, data)

    def test_put_refuses_overwrite_and_rotate_keeps_one_previous(self):
        self.svc.put("t", b"one")
        with self.assertRaises(KeyServiceError):
            self.svc.put("t", b"two")
        self.assertEqual(2, self.svc.rotate("t", b"two"))
        self.assertEqual(b"two", self.svc.get("t"))
        self.assertEqual(b"one", self.svc.get("t", previous=True))
        self.assertEqual(3, self.svc.rotate("t", b"three"))
        self.assertEqual(["arc.t.v1"], self.protector.destroyed)
        self.assertEqual(b"two", self.svc.get("t", previous=True))

    def test_revoke_destroys_every_version(self):
        self.svc.put("t", b"one")
        self.svc.rotate("t", b"two")
        self.svc.revoke("t")
        self.assertEqual({"arc.t.v1", "arc.t.v2"}, set(self.protector.destroyed))
        with self.assertRaises(KeyServiceError):
            self.svc.get("t")
        self.assertTrue(self.svc.list()[0]["revoked"])
        self.assertEqual(3, self.svc.put("t", b"fresh"))

    def test_names_are_constrained(self):
        for bad in ("../escape", "A", "", "x" * 65, "a/b", ".hidden"):
            with self.assertRaises(KeyServiceError, msg=bad):
                self.svc.put(bad, b"v")

    def test_value_bounds(self):
        with self.assertRaises(KeyServiceError):
            self.svc.put("t", b"")
        with self.assertRaises(KeyServiceError):
            self.svc.put("t", b"x" * (keyservice.MAX_VALUE + 1))

    def test_audit_chain_records_actions_and_detects_tampering(self):
        self.svc.put("t", b"secret-value-xyz", actor="human:o")
        self.svc.get("t", actor="process:library")
        with self.assertRaises(KeyServiceError):
            self.svc.get("missing", actor="process:x")
        entries = self.svc.audit_entries()
        self.assertEqual(["init", "put", "get", "get"], [e["action"] for e in entries])
        self.assertEqual("refused-missing", entries[-1]["result"])
        self.assertEqual((True, 4), self.svc.verify_audit())
        self.assertNotIn(b"secret-value-xyz", (self.root / "audit.jsonl").read_bytes())
        lines = (self.root / "audit.jsonl").read_bytes().splitlines()
        lines[1] = lines[1].replace(b'"actor":"human:o"', b'"actor":"human:x"')
        (self.root / "audit.jsonl").write_bytes(b"\n".join(lines) + b"\n")
        self.assertEqual((False, 3), self.svc.verify_audit())

    def test_refuses_loose_vault_permissions(self):
        if os.name != "posix":
            self.skipTest("POSIX permissions")
        os.chmod(self.root, 0o755)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts loose vault directory permissions are refused
        with self.assertRaises(KeyServiceError):
            self.reopen()

    def test_refuses_symlinked_record(self):
        if os.name != "posix":
            self.skipTest("symlinks")
        outside = Path(self.temp.name) / "planted.json"
        outside.write_text(json.dumps({"name": "t", "version": 1, "blob": "AA=="}))
        os.chmod(outside, 0o600)
        (self.root / "secrets" / "t.json").symlink_to(outside)
        with self.assertRaises(OSError):
            self.svc.get("t")

    def test_second_init_refused(self):
        with self.assertRaises(KeyServiceError):
            KeyService.init(self.root, _protector=self.protector)

    def test_auto_selection_never_chooses_aws_kms(self):
        self.assertNotIn("aws-kms", keyservice.AUTO_ORDER)
        with patch.object(keyservice.AwsKms, "available", classmethod(lambda cls: (True, "x"))):
            for name in keyservice.AUTO_ORDER:
                patcher = patch.object(keyservice.PROTECTORS[name], "available", classmethod(lambda cls: (False, "off")))
                patcher.start()
                self.addCleanup(patcher.stop)
            with self.assertRaises(KeyServiceError):
                keyservice.choose_protector()

    def test_aws_kms_needs_explicit_key_id(self):
        with patch.object(keyservice.AwsKms, "available", classmethod(lambda cls: (True, "x"))):
            with self.assertRaises(KeyServiceError):
                KeyService.init(Path(self.temp.name) / "aws", "aws-kms", {})

    def test_cli_put_get_to_file_and_fd(self):
        with patch.object(keyservice, "PROTECTORS", {**keyservice.PROTECTORS, "test-memory": lambda vid, params: self.protector}):
            config = json.loads((self.root / "vault.json").read_text())
            config["protector"] = "test-memory"
            (self.root / "vault.json").write_bytes(json.dumps(config).encode())
            with patch("sys.stdin", io.TextIOWrapper(io.BytesIO(b"tok-abcdefghijklmnop\n"))):
                self.assertEqual(0, keyservice.main(["--vault", str(self.root), "put", "gw-token"]))
            out = Path(self.temp.name) / "out"
            self.assertEqual(0, keyservice.main(["--vault", str(self.root), "get", "gw-token", "--to-file", str(out)]))
            self.assertEqual(b"tok-abcdefghijklmnop", out.read_bytes())
            if os.name == "posix":
                self.assertEqual(0, out.stat().st_mode & 0o077)
            self.assertEqual(1, keyservice.main(["--vault", str(self.root), "get", "gw-token", "--to-file", str(out)]))
            read, write = os.pipe()
            self.assertEqual(0, keyservice.main(["--vault", str(self.root), "get", "gw-token", "--to-fd", str(write)]))
            os.close(write)
            self.assertEqual(b"tok-abcdefghijklmnop", os.read(read, 100))
            os.close(read)


class KeyServiceReviewFixTests(KeyServiceTests):
    """Regressions for the 2026-12-06 runtime review of the key service."""

    def test_revoked_key_is_never_recreated_implicitly(self):
        self.svc.get_or_create("k", "purpose")
        self.svc.revoke("k")
        with self.assertRaises(KeyServiceError):
            self.svc.get_or_create("k", "purpose")

    def test_rotation_keeps_both_versions_when_sealing_fails(self):
        self.svc.put("t", b"one")
        self.svc.rotate("t", b"two")
        real = self.protector.seal
        self.protector.seal = lambda ref, value: (_ for _ in ()).throw(KeyServiceError("sealing failed"))
        with self.assertRaises(KeyServiceError):
            self.svc.rotate("t", b"three")
        self.protector.seal = real
        self.assertEqual(b"two", self.svc.get("t"))
        self.assertEqual(b"one", self.svc.get("t", previous=True))

    def test_concurrent_reads_keep_the_audit_chain_intact(self):
        import threading
        self.svc.put("t", b"value")
        threads = [threading.Thread(target=lambda: [self.reopen().get("t") for _ in range(20)]) for _ in range(4)]
        for th in threads: th.start()
        for th in threads: th.join()
        self.assertEqual((True, 82), self.svc.verify_audit()[:1] + (len(self.svc.audit_entries()),))

    def test_generated_values_are_printable_tokens(self):
        from arc_cli.keyservice import _value_from_stdin
        value = _value_from_stdin(type("A", (), {"generate": 32})())
        self.assertGreaterEqual(len(value), 43)
        value.decode("ascii")
        self.assertRegex(value.decode(), r"^[A-Za-z0-9_-]+$")


class LibraryKeyServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.protector = MemoryProtector()
        self.keys = KeyService.init(Path(self.temp.name) / "keys", _protector=self.protector)
        self.db = Path(self.temp.name) / "library.sqlite3"

    def test_library_key_lives_in_the_service_not_a_file(self):
        store = LibraryStore(str(self.db), keys=self.keys)
        self.addCleanup(store.close)
        self.assertFalse(self.db.with_suffix(".signing-key").exists())
        self.assertEqual(store._key, self.keys.get("library-signing-key"))
        reopened = LibraryStore(str(self.db), keys=self.keys)
        self.addCleanup(reopened.close)
        self.assertEqual(store._key, reopened._key)

    def test_revoked_library_key_does_not_return_from_the_legacy_file(self):
        LibraryStore(str(self.db)).close()  # leaves the legacy file key
        LibraryStore(str(self.db), keys=self.keys).close()  # imports it
        self.keys.revoke("library-signing-key")
        with self.assertRaises(LibrarySigningKeyError):
            LibraryStore(str(self.db), keys=self.keys)

    def test_existing_file_key_is_carried_into_the_service(self):
        LibraryStore(str(self.db)).close()
        legacy = self.db.with_suffix(".signing-key").read_bytes()
        store = LibraryStore(str(self.db), keys=self.keys)
        self.addCleanup(store.close)
        self.assertEqual(legacy, store._key)
        self.assertEqual(legacy, self.keys.get("library-signing-key"))

    def test_unavailable_service_refuses(self):
        self.keys.put("library-signing-key", b"k" * 32)
        self.protector.held.clear()
        with self.assertRaisesRegex(LibrarySigningKeyError, "refusing unsigned or fallback-signed writes"):
            LibraryStore(str(self.db), keys=self.keys)

    def test_signing_key_in_environment_is_refused(self):
        with patch.dict(os.environ, {"ARC_LIBRARY_SIGNING_KEY": "x" * 32}):
            with self.assertRaisesRegex(LibrarySigningKeyError, "environment variables"):
                LibraryStore(str(self.db))


@unittest.skipUnless(keyservice.Passphrase.available()[0], "optional cryptography package not installed")
class PassphraseProtectorTests(unittest.TestCase):
    def test_round_trip_and_wrong_passphrase(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        def with_passphrase(text, fn):
            read, write = os.pipe()
            os.write(write, text + b"\n")
            os.close(write)
            keyservice.Passphrase._cache.clear()
            try:
                with patch.dict(os.environ, {"ARC_KEYS_PASSPHRASE_FD": str(read)}):
                    return fn()
            finally:
                os.close(read)

        root = Path(temp.name) / "keys"
        svc = with_passphrase(b"correct horse battery", lambda: KeyService.init(root, "passphrase"))
        with_passphrase(b"correct horse battery", lambda: svc.put("t", b"value"))
        self.assertEqual(b"value", with_passphrase(b"correct horse battery", lambda: KeyService(root).get("t")))
        with self.assertRaises(KeyServiceError):
            with_passphrase(b"wrong passphrase!!", lambda: KeyService(root).get("t"))


class PassphraseCredentialTests(unittest.TestCase):
    """A service gets its passphrase from systemd's credentials directory, never from a variable."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.file = self.dir / "arc-keys-passphrase"
        self.file.write_bytes(b"sealed-random-passphrase\n")
        os.chmod(self.file, 0o400)

    def read(self):
        env = {"CREDENTIALS_DIRECTORY": str(self.dir)}
        with patch.dict(os.environ, env), patch.dict(os.environ, {}, clear=False) as e:
            e.pop("ARC_KEYS_PASSPHRASE_FD", None)
            return keyservice.Passphrase._read_passphrase("unused: ")

    def test_read_from_credentials_directory(self):
        self.assertEqual(self.read(), b"sealed-random-passphrase")

    @unittest.skipUnless(os.name == "posix", "file modes")
    def test_refused_when_other_accounts_can_read_it(self):
        os.chmod(self.file, 0o404)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts a key readable by other accounts is refused
        with self.assertRaises(KeyServiceError):
            self.read()

    def test_short_value_refused(self):
        os.chmod(self.file, 0o600)
        self.file.write_bytes(b"short\n")
        with self.assertRaises(KeyServiceError):
            self.read()


@unittest.skipUnless(os.environ.get("ARC_KEYS_LIVE_SYSTEMD") == "1" and keyservice.SystemdCreds.available()[0],
                     "live systemd-creds check (CI runs it as root on Linux)")
class SystemdCredsLiveTests(unittest.TestCase):
    def test_round_trip_bound_to_name(self):
        protector = keyservice.SystemdCreds("v", {})
        blob = protector.seal("arc.t.v1", b"value-123")
        self.assertNotIn(b"value-123", blob)
        self.assertEqual(b"value-123", protector.unseal("arc.t.v1", blob))
        with self.assertRaises(KeyServiceError):
            protector.unseal("arc.t.v2", blob)
        print("systemd-creds protection:", keyservice.SystemdCreds.available()[1])


@unittest.skipUnless(os.name == "nt", "Windows DPAPI")
class DPAPIProtectorTests(unittest.TestCase):
    def test_round_trip_bound_to_reference(self):
        protector = keyservice.WindowsDPAPI("v", {})
        blob = protector.seal("arc.t.v1", b"value")
        self.assertNotIn(b"value", blob)
        self.assertEqual(b"value", protector.unseal("arc.t.v1", blob))
        with self.assertRaises(KeyServiceError):
            protector.unseal("arc.t.v2", blob)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "POSIX ownership")
class VaultDirectoryTests(unittest.TestCase):
    """The vault and its secrets folder are never reached through a planted symlink."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def test_init_refuses_a_symlinked_vault_without_changing_its_target(self):
        target = self.dir / "elsewhere"
        target.mkdir(mode=0o755)
        link = self.dir / "vault"
        link.symlink_to(target)
        with self.assertRaises(keyservice.KeyServiceError):
            keyservice.KeyService.init(link, "passphrase", _protector=MemoryProtector())
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)

    def test_open_refuses_a_symlinked_secrets_folder(self):
        root = self.dir / "vault"
        keyservice.KeyService.init(root, "passphrase", _protector=MemoryProtector())
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        (root / "secrets").rmdir()
        (root / "secrets").symlink_to(elsewhere)
        with self.assertRaises(keyservice.KeyServiceError):
            keyservice.KeyService(root, MemoryProtector())


class AuditCheckpointTests(unittest.TestCase):
    """A checkpoint kept elsewhere detects a rewritten or truncated audit history."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "vault"
        self.svc = keyservice.KeyService.init(self.root, "passphrase", _protector=MemoryProtector())
        self.svc.put("alpha", b"one", "test")

    def test_intact_history_verifies_against_an_old_checkpoint(self):
        anchor = self.svc.checkpoint()
        self.svc.put("beta", b"two", "test")
        self.assertTrue(self.svc.verify_audit(anchor)[0])

    def test_rewritten_history_fails_even_when_rechained(self):
        anchor = self.svc.checkpoint()
        path = self.root / keyservice.AUDIT_FILE
        entries = [json.loads(l) for l in path.read_bytes().splitlines()]
        entries[-1]["actor"] = "someone-else"
        prev, out = keyservice.GENESIS, []
        for e in entries:  # an attacker with write access re-links the whole chain
            e["prev"] = prev
            line = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
            out.append(line)
            prev = hashlib.sha256(line).hexdigest()
        path.write_bytes(b"\n".join(out) + b"\n")
        self.assertTrue(self.svc.verify_audit()[0], "an unanchored chain cannot see this")
        self.assertFalse(self.svc.verify_audit(anchor)[0])

    def test_truncated_history_fails(self):
        self.svc.put("beta", b"two", "test")
        anchor = self.svc.checkpoint()
        path = self.root / keyservice.AUDIT_FILE
        lines = path.read_bytes().splitlines()
        path.write_bytes(b"\n".join(lines[:-1]) + b"\n")
        self.assertFalse(self.svc.verify_audit(anchor)[0])

    def test_checkpoint_from_another_vault_is_refused(self):
        other = keyservice.KeyService.init(self.root.parent / "other", "passphrase", _protector=MemoryProtector())
        with self.assertRaises(keyservice.KeyServiceError):
            self.svc.verify_audit(other.checkpoint())
