"""The world-readable exporter fingerprint is keyed, so it cannot confirm a guessed secret."""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "arc-exporter-env-fingerprint"


class FingerprintTests(unittest.TestCase):
    def test_no_unkeyed_digest_of_the_secret_file(self):
        text = SCRIPT.read_text()
        self.assertNotIn("sha256sum", text)
        self.assertIn("hmac.new(", text)
        self.assertIn("umask 077", text)

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0
                         and shutil.which("stat"), "runs as root on Linux (CI)")
    def test_fingerprint_is_keyed_and_key_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            secret, run, key = d / "exporter.env", d / "run", d / "state" / "fingerprint.key"
            secret.write_text("TOKEN=guessable\n")
            run.mkdir()
            env = dict(os.environ, ARC_EXPORTER_ENV=str(secret), ARC_INTEGRITY_RUNTIME=str(run), ARC_FINGERPRINT_KEY=str(key))
            subprocess.run(["sh", str(SCRIPT)], env=env, check=True)
            out = (run / "exporter-env.fingerprint").read_text()
            self.assertNotIn(hashlib.sha256(secret.read_bytes()).hexdigest(), out)
            self.assertIn("hmac-sha256=", out)
            self.assertEqual(key.stat().st_mode & 0o077, 0)
            first = out
            subprocess.run(["sh", str(SCRIPT)], env=env, check=True)
            self.assertEqual(first.split("hmac-sha256=")[1][:64], (run / "exporter-env.fingerprint").read_text().split("hmac-sha256=")[1][:64])


if __name__ == "__main__":
    unittest.main()
