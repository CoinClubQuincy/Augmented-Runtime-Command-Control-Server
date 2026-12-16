"""Reconcile the command registry against what can actually run.

A registry entry is a declaration, not evidence. This audit classifies every registered command
by what the repository itself can show, without executing anything:

* ``planned``: declared as planned, or has no provider operation.
* ``builtin-routed``: a builtin whose operation has a handler in ``runtime.builtin`` or
  ``library.library_builtin``.
* ``builtin-unrouted``: a builtin that would reach "unknown builtin operation".
* ``portable-tool``: runs a standard external tool (python3, docker, aws, systemctl, ...)
  that a clean host may install. Availability is host-specific.
* ``host-dependent``: runs an executable under a host-specific root (``{arc_bin}``,
  ``{junior}``, ``{jr_legacy}``, ``{ops}``, ``{product}``) that this repository does not contain.
* ``repo-executable``: runs an executable that this repository contains.

Separately it records whether a command id is exercised by the test suite. Neither column is
operational verification; that needs a receipt from a real run on a stated host.

``python -m arc_cli.capability_audit`` prints a summary; ``--json`` prints every row;
``--write`` regenerates ``docs/reference/CAPABILITY-AUDIT.md`` and ``--check`` fails if it is stale.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys

from .procenv import child_env
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs" / "reference" / "CAPABILITY-AUDIT.md"
HOST_ROOTS = ("{arc_bin}", "{junior}", "{jr_legacy}", "{ops}", "{product}")
# Interpreters and wrappers: the program that matters is their first argument.
WRAPPERS = {"python3", "python", "sudo", "bash", "sh", "env"}
# Host-specific helper programs installed on the founder's ARC host, not standard tools.
HOST_PREFIXES = ("junior-", "arc-", "jr-")
CLASSES = ("builtin-routed", "builtin-unrouted", "repo-executable", "portable-tool", "host-dependent", "planned")


def _function(path: Path, name: str) -> ast.FunctionDef:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise LookupError(f"{name} not found in {path.name}")


def handled_names(path: Path, function: str, param: str) -> tuple[set[str], set[str]]:
    """Exact names and prefixes that ``function`` compares its ``param`` against."""
    exact: set[str] = set()
    prefixes: set[str] = set()
    for node in ast.walk(_function(path, function)):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == param:
            for op, right in zip(node.ops, node.comparators):
                if isinstance(op, ast.Eq) and isinstance(right, ast.Constant) and isinstance(right.value, str):
                    exact.add(right.value)
                elif isinstance(op, ast.In) and isinstance(right, (ast.Set, ast.Tuple, ast.List)):
                    exact.update(e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "startswith"
              and isinstance(node.func.value, ast.Name) and node.func.value.id == param):
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    prefixes.add(arg.value)
                elif isinstance(arg, ast.Tuple):
                    prefixes.update(e.value for e in arg.elts if isinstance(e, ast.Constant))
    return exact, prefixes


def _status_groups() -> set[str]:
    """``<group>.status`` names answered by the generic runtime-group handler in ``builtin``."""
    source = ast.get_source_segment((ROOT / "arc_cli" / "runtime.py").read_text(encoding="utf-8"),
                                    _function(ROOT / "arc_cli" / "runtime.py", "builtin")) or ""
    match = re.search(r'name\.endswith\("\.status"\) and name\.split\("\.", 1\)\[0\] in \{([^}]*)\}', source)
    return {f"{g}.status" for g in re.findall(r'"([^"]+)"', match.group(1))} if match else set()


def _dispatch_operations() -> set[str]:
    """Builtin operations ``runtime.dispatch`` executes itself, before reaching ``builtin``."""
    source = ast.get_source_segment((ROOT / "arc_cli" / "runtime.py").read_text(encoding="utf-8"),
                                    _function(ROOT / "arc_cli" / "runtime.py", "dispatch")) or ""
    found = set(re.findall(r'cmd\.operation == "([^"]+)"', source))
    for group in re.findall(r'cmd\.(?:operation|raw\.get\("operation"\)) in \{([^}]*)\}', source):
        found.update(re.findall(r'"([^"]+)"', group))
    return found


def _routes():
    runtime = handled_names(ROOT / "arc_cli" / "runtime.py", "builtin", "name")
    runtime = (runtime[0] | _status_groups() | _dispatch_operations(), runtime[1])
    library = handled_names(ROOT / "arc_cli" / "library.py", "library_builtin", "operation")
    library_entry = {p for p in runtime[1]} | {"pack.activate"}
    return runtime, library, library_entry


def routed(operation: str, routes) -> bool:
    (r_exact, r_prefix), (l_exact, l_prefix), library_entry = routes
    goes_to_library = operation == "pack.activate" or any(operation.startswith(p) for p in library_entry
                                                          if p not in {"factory.policy.", "factory.agent.", "factory.broker.", "incident."})
    if goes_to_library and operation != "security.confrontations":
        return operation in l_exact or any(operation.startswith(p) for p in l_prefix)
    return operation in r_exact or any(operation.startswith(p) for p in r_prefix)


def tested_ids(commands) -> set[str]:
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "tests").glob("test_*.py")))
    found = set()
    for c in commands:
        if re.search(r"[\"']" + re.escape(c["id"]) + r"[\"']", text) or re.search(r"[\"']" + re.escape(c["path"]) + r"[\"']", text):
            found.add(c["id"])
    return found


def classify(command, routes, repo_files) -> str:
    if command.get("maturity") == "planned" or command.get("provider") == "none":
        return "planned"
    if command.get("provider") == "builtin":
        return "builtin-routed" if routed(command.get("operation", ""), routes) else "builtin-unrouted"
    argv = command.get("argv") or []
    if not argv:
        return "planned"
    exe = argv[0]
    rest = [a for a in argv[1:] if not a.startswith("-")]
    if exe in WRAPPERS and rest and (rest[0].startswith(HOST_ROOTS) or "/" in rest[0] or rest[0].endswith(".py")):
        exe = rest[0]  # python3 script.py, sudo /path/tool: classify the program actually run
    elif exe in WRAPPERS and rest and exe == "sudo":
        exe = rest[0]
    if exe.startswith(HOST_PREFIXES):
        return "host-dependent"
    if exe.startswith(HOST_ROOTS):
        return "repo-executable" if exe.split("/")[-1] in repo_files else "host-dependent"
    if "/" in exe:
        return "repo-executable" if exe.lstrip("./") in repo_files else "host-dependent"
    return "portable-tool"


def audit() -> dict:
    registry = json.loads((ROOT / "arc_cli" / "registry.json").read_text(encoding="utf-8"))
    commands = registry["commands"]
    routes = _routes()
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, text=True, capture_output=True,
                           env=child_env()).stdout.split()
    repo_files = set(files) | {f.split("/")[-1] for f in files if f.startswith(("bin/", "scripts/"))}
    tested = tested_ids(commands)
    rows = []
    for c in commands:
        rows.append({"id": c["id"], "path": c["path"], "domain": c.get("domain", ""), "provider": c.get("provider", ""),
                     "declared": c.get("maturity", ""), "effect": c.get("effect", ""),
                     "class": classify(c, routes, repo_files), "tested": c["id"] in tested,
                     "executable": (c.get("argv") or [""])[0] if c.get("provider") == "process" else c.get("operation", "")})
    return {"schema": "arc.capability-audit/v1", "commands": len(rows),
            "declared": dict(sorted(Counter(r["declared"] for r in rows).items())),
            "classes": {k: sum(r["class"] == k for r in rows) for k in CLASSES},
            "declared_operational_by_class": {k: sum(r["class"] == k and r["declared"] == "operational" for r in rows) for k in CLASSES},
            "tested": sum(r["tested"] for r in rows), "rows": rows}


def render(result: dict) -> str:
    rows = result["rows"]
    out = ["# Capability audit", "",
           "Generated by `python -m arc_cli.capability_audit --write`; CI fails if it is stale. Do not edit by hand.", "",
           "A registry entry is a declaration. This audit classifies each command by what this repository can show "
           "without executing anything. **No column here is operational verification**: that needs a receipt from a real "
           "run on a stated host.", "",
           f"**{result['commands']} registered commands.** Declared maturity: "
           + ", ".join(f"{v} {k}" for k, v in result["declared"].items()) + ".", "",
           "| Class | Meaning | All | Declared operational |", "| --- | --- | --- | --- |"]
    meaning = {
        "builtin-routed": "Builtin with a handler in this repository",
        "builtin-unrouted": "Builtin with no handler: would fail as an unknown operation",
        "repo-executable": "Runs an executable this repository contains",
        "portable-tool": "Runs a standard tool a clean host can install (availability is per host)",
        "host-dependent": "Runs an executable from a host-specific root that this repository does not contain",
        "planned": "Declared planned, or no provider operation",
    }
    for k in CLASSES:
        out.append(f"| `{k}` | {meaning[k]} | {result['classes'][k]} | {result['declared_operational_by_class'][k]} |")
    out += ["", f"{result['tested']} of {result['commands']} command ids are referenced by the test suite.", "",
            "Host-specific roots are `" + "`, `".join(HOST_ROOTS) + "`, expanded by `arc_cli/runtime.py:expand()` from "
            "environment variables. Commands under them run only on a host that provides those executables.", "",
            "## By domain", "", "| Domain | Commands | Builtin routed | Portable tool | Host-dependent | Unrouted | Planned | Tested |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for domain in sorted({r["domain"] for r in rows}):
        d = [r for r in rows if r["domain"] == domain]
        n = lambda k: sum(r["class"] == k for r in d)
        out.append(f"| {domain} | {len(d)} | {n('builtin-routed')} | {n('portable-tool')} | {n('host-dependent')} | "
                   f"{n('builtin-unrouted')} | {n('planned')} | {sum(r['tested'] for r in d)} |")
    unrouted = [r for r in rows if r["class"] == "builtin-unrouted"]
    out += ["", "## Builtins with no handler", ""]
    out += [f"- `{r['id']}` (operation `{r['executable']}`, declared {r['declared']})" for r in unrouted] or ["None."]
    out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Reconcile the command registry against what can actually run.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true", help="print every row as JSON")
    group.add_argument("--write", action="store_true", help=f"regenerate {REPORT.relative_to(ROOT)}")
    group.add_argument("--check", action="store_true", help="fail if the generated report is stale")
    args = parser.parse_args(argv)
    result = audit()
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    text = render(result)
    if args.write:
        REPORT.write_text(text, encoding="utf-8")
        return 0
    if args.check:
        current = REPORT.read_text(encoding="utf-8") if REPORT.exists() else ""
        if current != text:
            print(f"{REPORT.relative_to(ROOT)} is stale: run python -m arc_cli.capability_audit --write", file=sys.stderr)
            return 1
        print("Capability audit is current")
        return 0
    summary = {k: v for k, v in result.items() if k != "rows"}
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
