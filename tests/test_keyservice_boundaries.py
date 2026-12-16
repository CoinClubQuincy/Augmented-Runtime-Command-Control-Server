import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arc_cli import keyservice
from arc_cli.keyservice import KeyService, KeyServiceError


class FixtureProtector:
    name = "synthetic-fixture"


class KeyServiceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_protector_failure_never_reports_stderr(self):
        value = b'synthetic-sensitive-value'
        with patch.object(keyservice.subprocess, 'run', return_value=subprocess.CompletedProcess(['fixture'], 7, b'', value)):
            with self.assertRaises(KeyServiceError) as error:
                keyservice._run(['fixture'], value)
        self.assertNotIn(value.decode(), str(error.exception))
        self.assertIn('(7)', str(error.exception))

    def test_protector_timeout_and_oserror_are_sanitized(self):
        for failure in (subprocess.TimeoutExpired(['synthetic-sensitive-value'], 1, stderr=b'synthetic-sensitive-value'),
                        OSError('synthetic-sensitive-value')):
            with patch.object(keyservice.subprocess, 'run', side_effect=failure):
                with self.assertRaises(KeyServiceError) as error:
                    keyservice._run(['fixture'], b'synthetic-sensitive-value')
            self.assertNotIn('synthetic-sensitive-value', str(error.exception))
            self.assertTrue(error.exception.__suppress_context__)

    def test_oversized_file_is_not_silently_truncated(self):
        path = self.root/'record'
        path.write_bytes(b'12345')
        os.chmod(path, 0o600)
        self.assertEqual(keyservice._read_private(path, 5), b'12345')
        with self.assertRaises(KeyServiceError):
            keyservice._read_private(path, 4)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks and permissions')
    def test_initialization_rejects_symlinked_vault_without_chmod_or_write(self):
        outside = self.root/'outside'
        outside.mkdir(mode=0o755)
        link = self.root/'vault'
        link.symlink_to(outside, target_is_directory=True)
        mode = stat.S_IMODE(outside.stat().st_mode)
        with self.assertRaises(KeyServiceError):
            KeyService.init(link, _protector=FixtureProtector())
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), mode)
        self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_init_does_not_silently_chmod_existing_directory(self):
        vault = self.root/'vault'
        vault.mkdir(mode=0o755)
        os.chmod(vault, 0o755)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts init refuses a world-accessible existing vault dir
        with self.assertRaises(KeyServiceError):
            KeyService.init(vault, _protector=FixtureProtector())
        self.assertEqual(stat.S_IMODE(vault.stat().st_mode), 0o755)
        self.assertEqual(list(vault.iterdir()), [])

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_initialization_rejects_symlinked_secrets_directory(self):
        vault = self.root/'vault'
        vault.mkdir(mode=0o700)
        outside = self.root/'outside'
        outside.mkdir(mode=0o700)
        (vault/'secrets').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(KeyServiceError):
            KeyService.init(vault, _protector=FixtureProtector())
        self.assertFalse((vault/'vault.json').exists())
        self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_existing_service_rejects_replaced_secrets_directory(self):
        vault = self.root/'vault'
        service = KeyService.init(vault, _protector=FixtureProtector())
        (vault/'secrets').rmdir()
        outside = self.root/'outside'
        outside.mkdir(mode=0o700)
        (vault/'secrets').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(KeyServiceError):
            service.list()
        with self.assertRaises(KeyServiceError):
            service._record_path("fixture")
        with self.assertRaises(KeyServiceError):
            with service._locked():
                self.fail('unsafe vault lock admitted')
        with self.assertRaises(KeyServiceError):
            KeyService(vault, FixtureProtector())

    @unittest.skipUnless(os.name == 'posix', 'POSIX FIFO')
    def test_fifo_is_rejected_instead_of_blocking(self):
        fifo = self.root/'fifo'
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(KeyServiceError):
            keyservice._read_private(fifo)

    @unittest.skipUnless(os.name == 'posix', 'POSIX FIFO and permissions')
    def test_invalid_lock_file_is_rejected(self):
        vault = self.root/'vault'
        service = KeyService.init(vault, _protector=FixtureProtector())
        lock = vault/'.lock'
        os.mkfifo(lock, 0o600)
        with self.assertRaises(KeyServiceError):
            with service._locked():
                self.fail('FIFO lock admitted')
        lock.unlink()
        lock.write_bytes(b'')
        os.chmod(lock, 0o644)  # codeql[py/overly-permissive-file-permissions]: negative test — asserts a world-readable lock file is refused
        with self.assertRaises(KeyServiceError):
            with service._locked():
                self.fail('non-private lock admitted')

    def test_name_requires_complete_match(self):
        for name in ('fixture\n', None, 123):
            with self.assertRaises(KeyServiceError):
                KeyService._check_name(name)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_dangling_record_link_is_not_a_missing_secret(self):
        vault = self.root/'vault'
        service = KeyService.init(vault, _protector=FixtureProtector())
        missing = self.root/'missing'
        (vault/'secrets'/'fixture.json').symlink_to(missing)
        with self.assertRaises(OSError):
            service._record('fixture')
        self.assertFalse(missing.exists())


if __name__ == '__main__':
    unittest.main()
