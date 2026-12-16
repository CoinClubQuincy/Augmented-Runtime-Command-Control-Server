"""Child processes never inherit ARC's whole environment."""
import ast
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from arc_cli import procenv, runtime
from arc_cli.procenv import child_env, registry_env_errors

ROOT = Path(__file__).resolve().parents[1]

PLANTED = {
    "PATH": os.environ.get("PATH", ""),
    "HOME": "/home/example",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "ARC_REGISTRY": "/etc/arc/registry.json",
    "ARC_KEYS_DIR": "/var/lib/arc/keys",
    "ARC_SESSION_TOKEN": "planted-session-value",
    "ARC_TRUST_ENV_IDENTITY": "1",
    "ARC_ALLOW_SELF_APPROVAL": "1",
    "ARC_ACTOR": "someone-else",
    "ARC_KEYS_PASSPHRASE_FD": "9",
    "GH_TOKEN": "planted-gh-value",
    "AWS_SECRET_ACCESS_KEY": "planted-aws-value",
    "AWS_PROFILE": "observer",
    "OPENAI_API_KEY": "planted-model-value",
    "DATABASE_URL": "postgres://planted",
    "SSH_AUTH_SOCK": "/tmp/agent.sock",
    "UNRELATED_SETTING": "x",
    "DOCKER_HOST": "unix:///run/docker.sock",
}
PLANTED_VALUES = {v for k, v in PLANTED.items() if k not in {"PATH", "HOME", "LANG", "LC_ALL"}}


class ChildEnvTests(unittest.TestCase):
    def test_base_only_by_default(self):
        env = child_env(source=PLANTED)
        self.assertEqual(set(env), {"PATH", "HOME", "LANG", "LC_ALL"})

    def test_arc_config_forwards_pointers_not_controls_or_secrets(self):
        env = child_env(arc_config=True, source=PLANTED)
        self.assertIn("ARC_REGISTRY", env)
        self.assertIn("ARC_KEYS_DIR", env)
        for name in ("ARC_SESSION_TOKEN", "ARC_TRUST_ENV_IDENTITY", "ARC_ALLOW_SELF_APPROVAL",
                     "ARC_ACTOR", "ARC_KEYS_PASSPHRASE_FD", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY",
                     "OPENAI_API_KEY", "DATABASE_URL", "SSH_AUTH_SOCK", "UNRELATED_SETTING"):
            self.assertNotIn(name, env)

    def test_prefix_never_pulls_in_a_credential(self):
        env = child_env(("AWS_*", "GH_*"), source=PLANTED)
        self.assertIn("AWS_PROFILE", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("GH_TOKEN", env)

    def test_exact_name_is_the_only_way_to_forward_a_credential(self):
        env = child_env(("SSH_AUTH_SOCK",), source=PLANTED)
        self.assertEqual(env["SSH_AUTH_SOCK"], "/tmp/agent.sock")

    def test_identity_controls_cannot_be_declared_or_injected(self):
        env = child_env(("ARC_SESSION_TOKEN", "ARC_ACTOR"), source=PLANTED)
        self.assertNotIn("ARC_SESSION_TOKEN", env)
        self.assertNotIn("ARC_ACTOR", env)
        with self.assertRaises(ValueError):
            child_env(inject={"ARC_TRUST_ENV_IDENTITY": "1"}, source=PLANTED)
        with self.assertRaises(ValueError):
            child_env(inject={"BAD NAME": "x"}, source=PLANTED)

    def test_injected_values_win(self):
        env = child_env(inject={"NO_COLOR": "1", "TOOL_TOKEN": "scoped"}, source=PLANTED)
        self.assertEqual(env["TOOL_TOKEN"], "scoped")
        self.assertEqual(env["NO_COLOR"], "1")

    def test_windows_names_are_case_insensitive(self):
        env = child_env(source={"Path": "C:\\Windows", "SystemRoot": "C:\\Windows", "Gh_Token": "x"})
        self.assertEqual(set(env), {"Path", "SystemRoot"})

    def test_aws_selectors_carry_no_static_keys(self):
        env = child_env(procenv.AWS_ENV, source={**PLANTED, "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE",
                                                 "AWS_SESSION_TOKEN": "s",
                                                 "AWS_SHARED_CREDENTIALS_FILE": "/home/example/.aws/c"})
        self.assertIn("AWS_PROFILE", env)
        self.assertIn("AWS_SHARED_CREDENTIALS_FILE", env)
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            self.assertNotIn(name, env)


class RegistryEnvTests(unittest.TestCase):
    def test_plain_names_and_prefixes_accepted(self):
        self.assertEqual(registry_env_errors("x", ["GOPATH", "NODE_*"]), [])
        self.assertEqual(registry_env_errors("x", None), [])

    def test_credentials_and_controls_refused(self):
        for name in ("GH_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "ARC_ACTOR", "SSH_AUTH_SOCK"):
            self.assertTrue(registry_env_errors("x", [name]), name)
        self.assertTrue(registry_env_errors("x", "GOPATH"))
        self.assertTrue(registry_env_errors("x", ["bad name"]))

    def test_shipped_registry_is_clean(self):
        from arc_cli.registry import Registry
        self.assertFalse([e for e in Registry.load(None).errors() if "env" in e])


class SpawnedChildTests(unittest.TestCase):
    """A real child process started by the runtime sees none of the planted values."""

    def _child_env(self, runner):
        dump = [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"]
        with patch.dict(os.environ, PLANTED, clear=False):
            out = runner(dump)
        return json.loads(out)

    def test_probe_runner(self):
        env = self._child_env(lambda argv: runtime._run_result(argv, timeout=20)["stdout"])
        self.assertFalse(PLANTED_VALUES & set(env.values()) - {"unix:///run/docker.sock",
                                                                 "/etc/arc/registry.json",
                                                                 "/var/lib/arc/keys", "observer"})
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("ARC_SESSION_TOKEN", env)

    def test_head_runner(self):
        env = self._child_env(lambda argv: runtime._run_head(argv, timeout=20))
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("OPENAI_API_KEY", env)

    def test_registered_command_declares_extra_names(self):
        with patch.dict(os.environ, {**PLANTED, "GOPATH": "/go"}, clear=False):
            env = runtime.provider_env(["GOPATH"])
        self.assertEqual(env["GOPATH"], "/go")
        self.assertNotIn("GH_TOKEN", env)


SPAWN = {"run", "Popen", "check_output", "check_call", "call"}
RUNTIME_CODE = [*sorted((ROOT / "arc_cli").rglob("*.py")),
                *[p for p in sorted((ROOT / "bin").iterdir())
                  if p.is_file() and p.read_bytes()[:40].startswith(b"#!") and b"python" in p.read_bytes()[:40]],
                ROOT / "netrunner_gateway" / "server.py"]
# Developer tooling, not part of the runtime: they run under the developer's own
# shell or CI and need its git/toolchain environment (a pre-commit hook relies on
# GIT_INDEX_FILE, PyInstaller on the full Windows toolchain environment).
EXEMPT = {"tools/secret_scan.py", "tools/security/security_triage.py", "scripts/build_desktop.py",
          "netrunner_gateway/check.py"}


def _inherits(value: ast.AST) -> bool:
    src = ast.unparse(value)
    return "os.environ" in src or src in {"None"}


class NoInheritedEnvironmentTests(unittest.TestCase):
    def test_every_runtime_spawn_passes_a_constructed_environment(self):
        offenders = []
        for path in RUNTIME_CODE:
            rel = path.relative_to(ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not (isinstance(func, ast.Attribute) and func.attr in SPAWN
                        and isinstance(func.value, ast.Name) and func.value.id == "subprocess"):
                    continue
                env = next((k.value for k in node.keywords if k.arg == "env"), None)
                if env is None or _inherits(env):
                    offenders.append(f"{rel}:{node.lineno}")
        self.assertEqual(offenders, [], "subprocess calls must pass env=child_env(...) (see arc_cli/procenv.py)")

    def test_no_whole_environment_copies_in_runtime(self):
        offenders = [p.relative_to(ROOT).as_posix() for p in RUNTIME_CODE
                     if "os.environ.copy()" in p.read_text(encoding="utf-8") or "**os.environ" in p.read_text(encoding="utf-8")]
        self.assertEqual(offenders, [])

    def test_no_other_spawn_primitives(self):
        banned = ("os.system(", "os.popen(", "os.exec", "os.spawn", "os.posix_spawn", "create_subprocess_", "pty.spawn(")
        offenders = [f"{p.relative_to(ROOT).as_posix()}: {b}" for p in RUNTIME_CODE
                     for b in banned if b in p.read_text(encoding="utf-8")]
        self.assertEqual(offenders, [])

    def test_exemptions_are_still_developer_tooling(self):
        for rel in EXEMPT:
            self.assertTrue((ROOT / rel).is_file(), rel)
            self.assertNotIn(ROOT / rel, RUNTIME_CODE)


if __name__ == "__main__":
    unittest.main()
