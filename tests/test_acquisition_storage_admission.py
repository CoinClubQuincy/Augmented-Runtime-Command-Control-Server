import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from arc_cli.storage_governance import (
    ACQUISITION_STATE_ALLOWANCE, GIB, Filesystem, acquisition_capacity,
    acquisition_lock, require_acquisition_capacity,
)


def sample(device=1, used=40, available=55):
    return Filesystem('/fixture', device, 100*GIB, used*GIB, (100-used)*GIB,
                      available*GIB, 10000, 9000)


class AcquisitionStorageAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.vault = self.root / 'vault'
        self.state = self.root / 'state'
        self.state.mkdir()
        self.env = patch.dict(os.environ, {'ARC_LIBRARY_EXPECTED_MOUNT': ''})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_peak_two_copies_and_state_same_device(self):
        with patch('arc_cli.storage_governance.inspect', return_value=sample()):
            result = acquisition_capacity(self.vault, self.state, GIB)
        self.assertTrue(result['allowed'])
        self.assertEqual(len(result['targets']), 3)
        self.assertTrue(all(x['requested_bytes'] == 2*GIB + ACQUISITION_STATE_ALLOWANCE
                            for x in result['targets']))

    def test_separate_devices_accounted_separately(self):
        (self.vault / 'quarantine').mkdir(parents=True)
        (self.vault / 'objects' / 'sha256').mkdir(parents=True)
        def fake(path):
            return sample(2 if path == self.state else 1)
        with patch('arc_cli.storage_governance.inspect', side_effect=fake):
            result = acquisition_capacity(self.vault, self.state, GIB)
        self.assertEqual([x['requested_bytes'] for x in result['targets']],
                         [2*GIB, 2*GIB, ACQUISITION_STATE_ALLOWANCE])

    def test_promotion_headroom_blocks_even_if_one_copy_fits(self):
        with patch('arc_cli.storage_governance.inspect', return_value=sample(used=77, available=18)):
            self.assertFalse(acquisition_capacity(self.vault, self.state, 2*GIB)['allowed'])

    def test_state_filesystem_pressure_blocks(self):
        with patch('arc_cli.storage_governance.inspect', side_effect=lambda p: sample(2,94,1) if p == self.state else sample()):
            with self.assertRaises(PermissionError):
                require_acquisition_capacity(self.vault, self.state, GIB)

    def test_configured_missing_mount_does_not_create_vault(self):
        with patch.dict(os.environ, {'ARC_LIBRARY_EXPECTED_MOUNT': str(self.root)}):
            with self.assertRaises(PermissionError):
                with acquisition_lock(self.vault, self.state):
                    self.fail('unexpected admission')
        self.assertFalse(self.vault.exists())

    def test_escape_via_child_symlink_blocks(self):
        self.vault.mkdir()
        (self.vault/'quarantine').symlink_to(self.state, target_is_directory=True)
        self.assertFalse(acquisition_capacity(self.vault, self.state, 0)['allowed'])

    def test_unknown_probe_blocks(self):
        with patch('arc_cli.storage_governance.inspect', side_effect=OSError('missing counters')):
            self.assertFalse(acquisition_capacity(self.vault, self.state, 0)['allowed'])

    def test_lock_serializes_same_vault_and_releases_on_exception(self):
        with patch('arc_cli.storage_governance.inspect', return_value=sample()):
            with self.assertRaisesRegex(RuntimeError, 'fixture interruption'):
                with acquisition_lock(self.vault, self.state):
                    with self.assertRaisesRegex(PermissionError, 'holds the storage lock'):
                        with acquisition_lock(self.vault, self.state):
                            self.fail('concurrent admission')
                    raise RuntimeError('fixture interruption')
            with acquisition_lock(self.vault, self.state):
                self.assertTrue((self.vault/'.arc-storage-admission.lock').is_file())

    def test_lock_symlink_rejected(self):
        self.vault.mkdir()
        target = self.root/'protected'
        target.write_text('preserve')
        (self.vault/'.arc-storage-admission.lock').symlink_to(target)
        with patch('arc_cli.storage_governance.inspect', return_value=sample()):
            with self.assertRaises(OSError):
                with acquisition_lock(self.vault, self.state):
                    self.fail('unsafe lock accepted')
        self.assertEqual(target.read_text(), 'preserve')


if __name__ == '__main__':
    unittest.main()
