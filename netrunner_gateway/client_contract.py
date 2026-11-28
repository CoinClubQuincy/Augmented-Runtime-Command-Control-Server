"""Read-only source contract check across separately checked out Arc and NetRunner."""
import argparse
import json
from pathlib import Path
import re


def inspect_client(root: Path, capabilities: set[str]) -> list[str]:
    """Check the current source layout. A source match is not a runtime authorization grant."""
    errors = []
    bridge = (root / "Tools/ArcBridge.swift").read_text(encoding="utf-8")
    plan = (root / "Tools/StellaPlanRules.swift").read_text(encoding="utf-8")
    skill = (root / "Skills/Library/arc-status/SKILL.md").read_text(encoding="utf-8")
    plan_skill = (root / "Skills/Library/stella-plans/SKILL.md").read_text(encoding="utf-8")
    registry = (root / "Tools/ToolRegistry.swift").read_text(encoding="utf-8")
    if "static let observations = [" not in bridge:
        return ["missing Arc observation catalog"]
    catalog = bridge.split("static let observations = [", 1)[1].split("]", 1)[0]
    ids = re.findall(r'\("([a-z0-9_.]+)",\s*"[^"]+"\)', catalog)
    if len(ids) != len(set(ids)):
        errors.append("duplicate mobile capability IDs")
    for ident in sorted(capabilities - set(ids)):
        errors.append("missing mobile capability: " + ident)
    for ident in sorted(set(ids) - capabilities):
        errors.append("unexpected mobile capability: " + ident)
    expected_names = {"arc-" + ident.replace(".", "-") for ident in capabilities}
    if 'ArcBridge.register(into: self)' not in registry:
        errors.append("missing native Arc handler registration")
    if 'id.replacingOccurrences(of: ".", with: "-")' not in bridge:
        errors.append("derived Arc tool naming contract changed")
    skill_names = set(re.findall(r"(?m)^  - (arc-[a-z0-9-]+)\s*$", skill))
    for name in sorted(expected_names - skill_names):
        errors.append("missing Arc skill handler: " + name)
    mappings = re.findall(r'case \.([A-Za-z0-9]+): return "(arc-[a-z0-9-]+)"', plan)
    names = [name for _, name in mappings]
    if len(names) != len(set(names)):
        errors.append("duplicate Arc plan mapping")
    for name in sorted(expected_names - set(names)):
        errors.append("missing plan observation: " + name)
    for name in sorted(set(names) - expected_names):
        errors.append("unexpected plan observation: " + name)
    cases = dict(re.findall(r'case ([A-Za-z0-9]+) = "(arc\.[a-z0-9.]+)"', plan))
    if set(cases) != {case for case, _ in mappings}:
        errors.append("Arc plan enum and handler mappings disagree")
    for value in cases.values():
        if re.search(r"(?<![\w.])" + re.escape(value) + r"(?!\w|\.[a-z0-9])", plan_skill) is None:
            errors.append("plan skill omits operation: " + value)
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("netrunner", type=Path, help="Path to a local NetRunner development checkout")
    args = parser.parse_args()
    from .server import CAPABILITIES
    try:
        errors = inspect_client(args.netrunner, set(CAPABILITIES))
    except (OSError, UnicodeError, IndexError) as error:
        errors = ["Unable to inspect expected source files: " + type(error).__name__]
    print(json.dumps({"capability_count": len(CAPABILITIES), "errors": errors,
                      "scope": "source consistency only; no network, execution, or device test"}, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
