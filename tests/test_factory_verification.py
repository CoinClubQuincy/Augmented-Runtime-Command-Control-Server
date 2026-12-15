"""Offline, synthetic verification and bounded filesystem evidence tests."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from arc_cli import factory
from arc_cli.state import StateStore


class FactoryVerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = StateStore(str(Path(self.tmp.name) / "state.sqlite3"))
        self.addCleanup(self.store.close)
        self.store.register_agent("fixture-worker", "fixture", [], {"max_jobs": 1})
        self.actor = {"id": "fixture-verifier"}

    def claimed(self, criterion):
        job = self.store.create_job("fixture.command", "fixture", {}, criterion, "fixture rollback")["id"]
        self.store.assign_job(job, "fixture-worker")
        self.store.transition_job(job, {"assigned"}, "running", "fixture-worker")
        self.store.transition_job(job, {"running"}, "claimed", "fixture-worker")
        return job

    def verify(self, job, criterion):
        return factory.broker(self.store, self.actor, "job-verify", [job, criterion])

    def test_target_is_bound_before_verification(self):
        job = self.claimed("swarm-service:fixture-a")
        with patch.object(factory, "_docker") as probe:
            with self.assertRaises(PermissionError):
                self.verify(job, "swarm-service:fixture-b")
            probe.assert_not_called()
        self.assertEqual(self.store.job(job)["state"], "claimed")

    def test_missing_service_not_verified(self):
        job = self.claimed("swarm-service:fixture-a")
        with patch.object(factory, "_docker", return_value={"state": "live",
                "service_status": {"fixture-b": {"running": 1, "desired": 1}}}):
            self.assertFalse(self.verify(job, "swarm-service:fixture-a")["verified"])
        self.assertEqual(self.store.job(job)["state"], "failed")

    def test_underreplicated_service_not_verified(self):
        job = self.claimed("swarm-service:fixture-a")
        with patch.object(factory, "_docker", return_value={"state": "live",
                "service_status": {"fixture-a": {"running": 0, "desired": 1}}}):
            self.assertFalse(self.verify(job, "swarm-service:fixture-a")["verified"])

    def test_zero_replica_service_not_verified(self):
        job = self.claimed("swarm-service:fixture-a")
        with patch.object(factory, "_docker", return_value={"state": "live",
                "service_status": {"fixture-a": {"running": 0, "desired": 0}}}):
            self.assertFalse(self.verify(job, "swarm-service:fixture-a")["verified"])

    def test_exact_live_service_verified(self):
        job = self.claimed("swarm-service:fixture-a")
        with patch.object(factory, "_docker", return_value={"state": "live",
                "service_status": {"fixture-a": {"running": 2, "desired": 2}}}):
            self.assertTrue(self.verify(job, "swarm-service:fixture-a")["verified"])
        receipt = self.store.job_receipts(job)[0]
        self.assertEqual(receipt["evidence"]["verified_by"], self.actor["id"])
        self.assertEqual(receipt["evidence"]["target"], "fixture-a")

    def test_docker_listing_parses_exact_names(self):
        completed = subprocess.CompletedProcess([], 0, "fixture-a 2/2\nfixture-b 0/1\n", "")
        with patch.object(factory.subprocess, "run", return_value=completed):
            status = factory._docker()
        self.assertEqual(status["service_status"]["fixture-a"], {"running": 2, "desired": 2})
        self.assertEqual(status["unhealthy"], ["fixture-b 0/1"])

    def test_stale_data_source_not_verified(self):
        job = self.claimed("data-source:fixture-a")
        with patch.object(factory, "data_plane_status", return_value={"available": True,
                "age_seconds": 999, "freshness": "cached",
                "snapshot": {"sources": [{"id": "fixture-a", "state": "live"}]}}):
            self.assertFalse(self.verify(job, "data-source:fixture-a")["verified"])

    def test_fresh_exact_source_verified(self):
        job = self.claimed("data-source:fixture-a")
        with patch.object(factory, "data_plane_status", return_value={"available": True,
                "age_seconds": 10, "freshness": "live",
                "snapshot": {"sources": [{"id": "fixture-a", "state": "live"}]}}):
            self.assertTrue(self.verify(job, "data-source:fixture-a")["verified"])

    def test_probe_failure_does_not_leave_job_verifying(self):
        job = self.claimed("data-source:fixture-a")
        with patch.object(factory, "data_plane_status", side_effect=ValueError("unknown source")):
            self.assertFalse(self.verify(job, "data-source:fixture-a")["verified"])
        self.assertEqual(self.store.job(job)["state"], "failed")

    def test_filesystem_evidence_refuses_file_symlinks(self):
        root = Path(self.tmp.name) / "allowed"
        root.mkdir()
        outside = Path(self.tmp.name) / "outside.md"
        outside.write_text("fixture", encoding="utf-8")
        (root / "valid.md").write_text("fixture", encoding="utf-8")
        try:
            (root / "linked.md").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with patch.object(factory, "ROOTS", (("fixture", root),)):
            self.assertEqual([p.name for _, p in factory._safe_files()], ["valid.md"])


if __name__ == "__main__":
    unittest.main()
