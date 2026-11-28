"""Local, non-deploying NetRunner gateway certification entry point."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--full-arc-suite", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    from arc_cli.registry import Registry
    from netrunner_gateway.server import CAPABILITIES
    registry = Registry.load()
    errors = []
    for ident, words in CAPABILITIES.items():
        command, rest = registry.match(list(words), "arc")
        if not command or rest or command.id != ident or command.effect != "observe" or command.maturity != "operational":
            errors.append(ident)
    if errors:
        print(json.dumps({"registry_mismatch": errors}))
        return 1
    suites = ["test_netrunner_*.py"] if not args.full_arc_suite else ["test*.py"]
    for suite in suites:
        proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", suite, "-v"], cwd=root)
        if proc.returncode:
            return proc.returncode
    print("Registry and requested test suites passed. Live authorization, TLS, LAN and device validation still required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
