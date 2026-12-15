import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arc_cli.storage_governance import Filesystem, assess, census, inspect, require_capacity, GIB


def fs(used=40, available=55):
    return Filesystem('/fixture', 1, 100*GIB, used*GIB, (100-used)*GIB,
                      available*GIB, 10000, 9000)


class StorageGovernanceTests(unittest.TestCase):
    def test_available_excludes_reserve(self):
        sample = fs()
        self.assertEqual(sample.reserved, 5*GIB)
        self.assertAlmostEqual(sample.utilization, 40/95)

    def test_healthy_admission(self):
        self.assertTrue(assess(fs(), 2*GIB)['allowed'])

    def test_critical_denied(self):
        self.assertFalse(assess(fs(94, 1), 0)['allowed'])

    def test_projected_threshold(self):
        self.assertIn('projected-utilization-limit', assess(fs(79, 16), 3*GIB)['reasons'])

    def test_reserved_blocks_not_admitted(self):
        self.assertIn('insufficient-available-bytes', assess(fs(93, 2), 2*GIB)['reasons'])

    def test_invalid_budget(self):
        for amount in (-1, True, 1.2):
            with self.assertRaises(ValueError):
                assess(fs(), amount)

    def test_inode_pressure(self):
        from dataclasses import replace
        self.assertFalse(assess(replace(fs(), available_inodes=1), 0)['allowed'])

    def test_missing_path_denied(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(PermissionError):
                require_capacity(Path(d)/'missing', 0)

    def test_unmounted_target_denied(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(PermissionError):
                require_capacity(Path(d), 0, expected_mount=Path(d))

    def test_probe_failure_denied(self):
        with tempfile.TemporaryDirectory() as d, patch('arc_cli.storage_governance.inspect', side_effect=OSError('test')):
            with self.assertRaises(PermissionError):
                require_capacity(Path(d), 0)

    def test_census_hardlinks_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            a = root/'a'; a.write_bytes(b'x'*8192)
            os.link(a, root/'b'); (root/'c').symlink_to(a)
            result = census(root)
            self.assertEqual(result['allocated_bytes_observed'], a.stat().st_blocks*512)
            self.assertEqual(len(result['largest_files']), 1)
            self.assertTrue(result['scan_complete_within_limits'])
            self.assertIsNone(result['reclaimable_bytes'])

    def test_bounded_scan(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(3): (Path(d)/str(i)).touch()
            result = census(Path(d), max_entries=1)
            self.assertTrue(result['limit_reached'])
            self.assertFalse(result['scan_complete_within_limits'])

    def test_live_fixture_probe(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertGreater(inspect(Path(d)).total, 0)


if __name__ == '__main__':
    unittest.main()
