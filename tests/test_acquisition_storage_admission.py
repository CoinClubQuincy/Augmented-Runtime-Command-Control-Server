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


class RealAcquisitionTransactionTests(unittest.TestCase):
    """Exercise actual ARC transactions with synthetic sources; no network."""

    def setUp(self):
        from arc_cli.acquisition import AcquisitionManager
        from arc_cli.library import LibraryStore, MutationContext
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = LibraryStore(str(self.root / 'library.sqlite3'))
        self.addCleanup(self.store.close)
        self.manager = AcquisitionManager(self.store, self.root / 'vault')
        self.sequence = 0
        self.context_class = MutationContext
        env = patch.dict(os.environ, {'ARC_LIBRARY_EXPECTED_MOUNT': ''})
        env.start()
        self.addCleanup(env.stop)
        probe = patch('arc_cli.storage_governance.inspect', return_value=sample())
        probe.start()
        self.addCleanup(probe.stop)
        policy = {'name': 'synthetic fixture', 'source_type': 'catalog',
                  'authority': 'fixture', 'allowed_hosts': ['example.org'],
                  'license': 'fixture', 'category': 'knowledge', 'max_object_bytes': 4096}
        self.manager.register_source('SRC-storage-fixture', policy,
                                     self.context('acquisition.source.register', policy))
        self.job = {'url': 'https://example.org/fixture', 'max_bytes': 4096}
        self.manager.enqueue('ACQ-storage-fixture', 'SRC-storage-fixture',
                             self.job, self.context('acquisition.enqueue', self.job))

    def context(self, operation, payload):
        self.sequence += 1
        return self.context_class.for_payload(
            'storage-fixture-' + str(self.sequence), self.store.revision,
            operation, 'human:fixture', operation, payload)

    def job_state(self):
        row = self.store.db.execute(
            'SELECT state,attempts FROM acquisition_jobs WHERE id=?',
            ('ACQ-storage-fixture',)).fetchone()
        return tuple(row)

    def test_denied_claim_rolls_back_without_consuming_job(self):
        def gate(vault, state, amount):
            if amount:
                raise PermissionError('fixture storage denial')
            return {}
        revision = self.store.revision
        with patch('arc_cli.storage_governance.require_acquisition_capacity', side_effect=gate), \
                patch.object(self.manager, '_download') as download:
            with self.assertRaisesRegex(PermissionError, 'fixture storage denial'):
                self.manager.run_one(self.context('acquisition.run', self.job))
            download.assert_not_called()
        self.assertEqual(self.job_state(), ('queued', 0))
        self.assertEqual(self.store.revision, revision)
        self.assertTrue(self.store.verify_chain()['valid'])

    def test_successful_replay_returns_receipt_without_second_download(self):
        import hashlib
        outcome = {'ok': True, 'digest': 'sha256:' + hashlib.sha256(b'fixture').hexdigest(),
                   'bytes': 7, 'path': str(self.root / 'vault' / 'fixture'),
                   'media_type': 'text/plain', 'executable': False, 'disposition': 'vaulted',
                   'network': {'host': 'example.org'}, 'final_url': self.job['url'],
                   'scan': {'engine': 'fixture', 'exit': 0}}
        context = self.context('acquisition.run', self.job)
        with patch.object(self.manager, '_download', return_value=outcome) as download:
            first = self.manager.run_one(context)
            replay = self.manager.run_one(context)
            download.assert_called_once()
        self.assertTrue(replay['idempotent_replay'])
        self.assertEqual(first['receipt_event'], replay['receipt_event'])
        self.assertEqual(first['data'], replay['data'])
        self.assertEqual(self.job_state(), ('complete', 1))
        self.assertTrue(self.store.verify_chain()['valid'])

    def test_failed_replay_returns_blocked_receipt_without_second_download(self):
        context = self.context('acquisition.run', self.job)
        with patch.object(self.manager, '_download', side_effect=OSError('fixture failure')) as download:
            first = self.manager.run_one(context)
            replay = self.manager.run_one(context)
            download.assert_called_once()
        self.assertTrue(replay['idempotent_replay'])
        self.assertEqual(first['data'], replay['data'])
        self.assertEqual(self.job_state(), ('blocked', 1))
        self.assertTrue(self.store.verify_chain()['valid'])

    def test_interrupted_claim_requires_reconciliation(self):
        context = self.context('acquisition.run', self.job)
        self.assertTrue(self.manager._claim(context)['data']['claimed'])
        with patch.object(self.manager, '_download') as download:
            with self.assertRaisesRegex(PermissionError, 'reconcile unresolved outcome'):
                self.manager.run_one(context)
            download.assert_not_called()
        self.assertEqual(self.job_state(), ('downloading', 1))
        self.assertTrue(self.store.verify_chain()['valid'])


if __name__ == '__main__':
    unittest.main()
