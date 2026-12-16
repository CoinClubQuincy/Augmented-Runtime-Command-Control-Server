"""Live cross-account isolation: the broker under its own account, real clients under others.

Needs Linux, root (to create throwaway accounts) and the optional `cryptography` package.
Runs in CI with:  sudo -E env ARC_BROKER_LIVE=1 python -m unittest tests.test_broker_live -v

What it proves, with real accounts, file permissions and kernel peer credentials:
  * the ARC runtime account gets exactly its workload's grant through the socket;
  * it cannot read the vault, the broker's credentials, the audit log or the broker's memory;
  * an account outside the client group cannot reach the socket at all;
  * another workload's account gets its own secret and nothing else;
  * the audit chain verifies and never holds a value.
"""
import json
import os
import pwd
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIVE = sys.platform.startswith("linux") and os.environ.get("ARC_BROKER_LIVE") == "1" and os.geteuid() == 0
BROKER, RUNTIME, OTHER, OUTSIDER, CLIENTS = "arcbrk-t", "arcrt-t", "arcgw-t", "arcout-t", "arcclients-t"


def _sh(*argv):
    subprocess.run(argv, check=True, capture_output=True)


@unittest.skipUnless(LIVE, "set ARC_BROKER_LIVE=1 and run as root on Linux")
class LiveBrokerIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _sh("groupadd", "-f", CLIENTS)
        for user in (BROKER, RUNTIME, OTHER, OUTSIDER):
            try:
                pwd.getpwnam(user)
            except KeyError:
                _sh("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
        cls.dir = Path(tempfile.mkdtemp(prefix="arc-broker-live-"))
        os.chmod(cls.dir, 0o755)  # codeql[py/overly-permissive-file-permissions]: live multi-user test — temp dir must be traversable by the separate broker and client accounts
        src = cls.dir / "src"
        shutil.copytree(ROOT / "arc_cli", src / "arc_cli", ignore=shutil.ignore_patterns("__pycache__"))
        (src / "bin").mkdir()
        shutil.copy2(ROOT / "bin" / "arc-broker", src / "bin" / "arc-broker")
        for path in [src, *src.rglob("*")]:
            os.chmod(path, 0o755 if path.is_dir() or path.name == "arc-broker" else 0o644)  # codeql[py/overly-permissive-file-permissions]: live multi-user test — source tree must be readable/executable by the dedicated broker account
        b = pwd.getpwnam(BROKER)
        clients_gid = int(subprocess.run(["getent", "group", CLIENTS], capture_output=True, text=True,
                                         check=True).stdout.split(":")[2])
        cls.state, cls.creds, cls.rundir = cls.dir / "state", cls.dir / "creds", cls.dir / "run"
        for path, gid, mode in ((cls.state, b.pw_gid, 0o700), (cls.creds, b.pw_gid, 0o700), (cls.rundir, clients_gid, 0o750)):
            path.mkdir()
            os.chown(path, b.pw_uid, gid)
            os.chmod(path, mode)
        passphrase = cls.creds / "arc-keys-passphrase"
        passphrase.write_text(secrets.token_urlsafe(24) + "\n")
        os.chown(passphrase, b.pw_uid, b.pw_gid)
        os.chmod(passphrase, 0o400)
        cls.vault, cls.sock, cls.audit = cls.state / "vault", cls.rundir / "broker.sock", cls.state / "audit.jsonl"
        config = {"version": 1, "backend": {"type": "keyservice", "vault": str(cls.vault)},
                  "socket": str(cls.sock), "audit": str(cls.audit), "rate_per_minute": 100,
                  "workloads": {"library": {"accounts": [RUNTIME], "secrets": ["library-signing-key"]},
                                "netrunner-gateway": {"accounts": [OTHER], "secrets": ["gateway-token"]}}}
        cls.config = cls.dir / "broker.json"
        cls.config.write_text(json.dumps(config))
        os.chmod(cls.config, 0o644)  # codeql[py/overly-permissive-file-permissions]: root-owned, world-readable config is the broker's required secure state (not a secret)
        cls.env = {"PATH": "/usr/bin:/bin", "HOME": str(cls.state), "PYTHONPATH": str(src), "LANG": "C.UTF-8",
                   "CREDENTIALS_DIRECTORY": str(cls.creds), "ARC_KEYS_DIR": str(cls.vault)}
        cls.as_user(BROKER, (), "from arc_cli.keyservice import KeyService as K\n"
                    "s = K.init(protector='passphrase')\n"
                    "s.put('library-signing-key', b'live-library-value-1')\n"
                    "s.put('gateway-token', b'live-gateway-value-2')\nprint('{}')", env=cls.env)
        cls.broker = subprocess.Popen([sys.executable, str(src / "bin" / "arc-broker"), "serve", "--config", str(cls.config)],
                                      user=BROKER, group=CLIENTS, extra_groups=[], env=cls.env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(100):
            if cls.sock.exists():
                break
            if cls.broker.poll() is not None:
                raise RuntimeError(cls.broker.stderr.read().decode())
            time.sleep(0.1)
        else:
            raise RuntimeError("broker did not start")

    @classmethod
    def tearDownClass(cls):
        cls.broker.terminate()
        cls.broker.wait(10)
        shutil.rmtree(cls.dir, ignore_errors=True)

    @classmethod
    def as_user(cls, user, groups, code, env=None):
        env = env or {"PATH": "/usr/bin:/bin", "HOME": "/", "PYTHONPATH": str(cls.dir / "src"),
                      "ARC_BROKER_SOCKET": str(cls.sock), "LANG": "C.UTF-8"}
        run = subprocess.run([sys.executable, "-c", code], user=user, group=user, extra_groups=list(groups),
                             env=env, capture_output=True, text=True, timeout=60)
        if run.returncode:
            raise AssertionError(f"{user}: {run.stderr[-2000:]}")
        return json.loads(run.stdout.strip().splitlines()[-1])

    PROBE = """
import json, os
from arc_cli.broker import BrokerKeys, BrokerError
out = {{}}
def attempt(label, fn):
    try:
        value = fn()
        out[label] = "ok:" + (value.decode() if isinstance(value, bytes) else str(value))
    except PermissionError:
        out[label] = "EACCES"
    except BrokerError as exc:
        out[label] = "refused:" + str(exc).split(": ")[-1]
    except Exception as exc:
        out[label] = type(exc).__name__
attempt("library", lambda: BrokerKeys("library").get("library-signing-key"))
attempt("gateway", lambda: BrokerKeys("netrunner-gateway").get("gateway-token"))
attempt("library_gateway_token", lambda: BrokerKeys("library").get("gateway-token"))
attempt("vault_list", lambda: os.listdir("{vault}"))
attempt("vault_config", lambda: open("{vault}/vault.json", "rb").read())
attempt("passphrase", lambda: open("{creds}/arc-keys-passphrase", "rb").read())
attempt("audit", lambda: open("{audit}", "rb").read())
attempt("broker_environ", lambda: open("/proc/{pid}/environ", "rb").read())
attempt("broker_mem", lambda: open("/proc/{pid}/mem", "rb").read(1))
print(json.dumps(out))
"""

    def probe(self, user, groups):
        code = self.PROBE.format(vault=self.vault, creds=self.creds, audit=self.audit, pid=self.broker.pid)
        return self.as_user(user, groups, code)

    def test_runtime_account_gets_only_its_grant_and_never_the_vault(self):
        out = self.probe(RUNTIME, [CLIENTS])
        self.assertEqual(out["library"], "ok:live-library-value-1")
        self.assertEqual(out["gateway"], "refused:denied")
        self.assertEqual(out["library_gateway_token"], "refused:denied")
        for label in ("vault_list", "vault_config", "passphrase", "audit", "broker_environ", "broker_mem"):
            self.assertEqual(out[label], "EACCES", label)

    def test_other_workload_account_is_confined_to_its_own_grant(self):
        out = self.probe(OTHER, [CLIENTS])
        self.assertEqual(out["gateway"], "ok:live-gateway-value-2")
        self.assertEqual(out["library"], "refused:denied")
        self.assertEqual(out["vault_list"], "EACCES")

    def test_account_outside_the_client_group_cannot_reach_the_socket(self):
        out = self.probe(OUTSIDER, [])
        self.assertTrue(out["library"].startswith("refused:"), out["library"])
        self.assertIn("ermission", out["library"])

    def test_audit_chain_verifies_and_holds_no_values(self):
        self.probe(RUNTIME, [CLIENTS])
        result = self.as_user(BROKER, (), "import json\nfrom pathlib import Path\nfrom arc_cli.broker import Audit\n"
                              f"a = Audit(Path('{self.audit}'))\nok, n = a.verify()\n"
                              "raw = a.path.read_bytes()\n"
                              "print(json.dumps({'ok': ok, 'n': n, 'leak': b'live-' in raw, "
                              "'decisions': sorted({__import__('json').loads(l)['decision'] for l in raw.splitlines()})}))",
                              env=self.env)
        self.assertTrue(result["ok"])
        self.assertFalse(result["leak"])
        self.assertIn("granted", result["decisions"])
        self.assertIn("denied", result["decisions"])


if __name__ == "__main__":
    unittest.main()
