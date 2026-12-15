from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
from typing import Any

from . import __version__
from .redact import scrub_obj
from .registry import Registry
from .runtime import builtin, dispatch


def _human(result: dict[str, Any]) -> None:
    data = result.get("data")
    if isinstance(data, dict) and set(data) >= {"stdout", "stderr"}:
        if data.get("stdout"): print(data["stdout"], end="")
        if data.get("stderr"): print(data["stderr"], end="", file=sys.stderr)
        return
    if isinstance(data, dict) and isinstance(data.get("commands"), list) and "count" in data:
        for c in data["commands"]:
            mark = " " if c["available"] else "×"
            print(f"{mark} {c['path']:<30} [{c['effect']:<13}] {c['summary']}")
        print(f"\n{data['count']} commands")
        return
    if data is not None:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    if result.get("error"):
        print(f"arc: {result['state']}: {result['error']}", file=sys.stderr)


def _to_table(payload: Any) -> str:
    if isinstance(payload, list) and payload and all(isinstance(x, dict) for x in payload):
        cols: list[str] = []
        for row in payload:
            for k in row:
                if k not in cols:
                    cols.append(k)
        w = {c: max(len(str(c)), *(len(str(r.get(c, ""))) for r in payload)) for c in cols}
        lines = ["  ".join(str(c).ljust(w[c]) for c in cols),
                 "  ".join("-" * w[c] for c in cols)]
        for r in payload:
            lines.append("  ".join(str(r.get(c, "")).ljust(w[c]) for c in cols))
        return "\n".join(lines)
    if isinstance(payload, dict):
        wk = max((len(str(k)) for k in payload), default=0)
        return "\n".join(f"{str(k).ljust(wk)}  {v}" for k, v in payload.items())
    if isinstance(payload, list):
        return "\n".join(str(x) for x in payload)
    return str(payload)


def render(result: dict[str, Any], fmt: str | None, query: str | None, quiet: bool, verbose: bool) -> None:
    """Output mastery: choose payload (data vs full governed result), filter with JMESPath,
    and format as json|yaml|table|text — with --quiet (payload only) and --verbose (all metadata)."""
    payload: Any = result if verbose else (result.get("data") if result.get("data") is not None else result)
    # Provider commands emit JSON to stdout as a string; surface it so --query / -o can shape it.
    if (query or fmt in ("json", "yaml", "yml", "table")) and isinstance(payload, dict) and isinstance(payload.get("stdout"), str):
        _s = payload["stdout"].strip()
        if _s[:1] in "[{":
            try:
                payload = json.loads(_s)
            except ValueError:
                pass
    if query:
        try:
            import jmespath
            payload = jmespath.search(query, payload)
        except Exception as exc:  # a bad query must not crash the CLI
            print(f"query error: {exc}", file=sys.stderr); return
    if quiet:
        if payload is None:
            return
        print(payload if isinstance(payload, (str, int, float, bool))
              else json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
        return
    fmt = fmt or "text"
    if fmt == "jsonl":
        # One canonical payload per line makes --watch safe for event consumers.
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    elif fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif fmt in ("yaml", "yml"):
        import yaml
        print(yaml.safe_dump(payload, sort_keys=False, allow_unicode=True, default_flow_style=False).rstrip())
    elif fmt == "table":
        print(_to_table(payload))
    elif query or verbose:  # payload was reshaped; render it structurally, not via the human view
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        _human(result)


def _usage(surface: str) -> None:
    print(f"""{surface} — {'Junior console over the unified Arc graph' if surface == 'jr' else 'the command spine for the entire box'}

usage: {surface} [--json|--jsonl] [--dry-run] [--yes] [--approval ID] [--model ID] [--session TOKEN] <noun> <verb> [args...]

start here:
  {surface} context                 bounded orientation packet
  {surface} command list            discover the command graph
  {surface} command search <text>   search capabilities
  {surface} command show <id|path>  inspect authority and provider contract
  {surface} command explain <id>    governance contract + whether YOU can run it (alias: {surface} why <id>)
  {surface} command examples <id>   example invocations for a command
  {surface} system doctor           validate registry and providers
  {surface} intent plan "..."        map intent to governed capabilities
  {surface} do "list virtual machines" safely execute unambiguous read intent

tab completion:
  eval "$({surface} completion generate bash)"   # add to ~/.bashrc  (zsh: completion generate zsh)

version: {__version__}
""")


JR_ALIASES = {
    "status": ["junior", "status"], "ask": ["junior", "ask"],
    "as": ["junior", "ask-as"],
    "chat": ["junior", "chat"], "trace": ["junior", "trace"],
    "trace-index": ["junior", "trace-index"],
    "focus": ["junior", "focus"], "state": ["junior", "state"],
    "board": ["junior", "board"], "models": ["model", "list"],
    "grade": ["dojo", "grade"], "dojo": ["dojo", "run"],
    "trend": ["dojo", "trend"], "report": ["dojo", "report"],
    "orch-test": ["dojo", "orchestrator-test"],
    "memory": ["junior", "memory"], "findings": ["finding", "list"],
    "orchestrate": ["intent", "submit"], "workflow": ["job", "run"],
}

# Generic ergonomic shortcuts — resolve on BOTH surfaces (arc + jr), unlike the Junior-specific
# JR_ALIASES above. Applied before surface routing so `arc-spine why <cmd>` / `jr-spine history` work.
GENERIC_ALIASES = {
    "explain": ["command", "explain"],
    "examples": ["command", "examples"], "completion": ["completion", "generate"],
    "history": ["history", "show"], "replay": ["request", "replay"],
}


def _read_session_file(raw_path: str) -> str:
    """Read an ARC session credential without accepting a world-readable file."""
    path = Path(raw_path).expanduser()
    # Native session-file admission currently requires POSIX descriptor security.
    # Do not substitute a Windows permission check that cannot verify its ACL.
    if not all(hasattr(os, name) for name in ("getuid", "O_NOFOLLOW", "O_NONBLOCK")):
        raise ValueError("secure session credential file admission unavailable on this platform")
    fd = None
    try:
        # Open once, without following the final symlink or blocking on a FIFO.
        # Validate and read the same descriptor, not a second pathname lookup.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("session credential file must be an owner-only regular file")
        limit = 4096
        if info.st_size > limit:
            raise ValueError("session credential file exceeds size limit")
        with os.fdopen(fd, "rb") as handle:
            fd = None
            raw = handle.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("session credential file exceeds size limit")
        token = raw.decode("utf-8").strip()
    except (OSError, UnicodeError):
        raise ValueError("cannot securely read session credential file") from None
    finally:
        if fd is not None:
            os.close(fd)
    if not token:
        raise ValueError("session credential file is empty")
    if any(ord(char) <= 32 or ord(char) >= 127 for char in token):
        raise ValueError("session credential file contains invalid characters")
    return token


def _deliver_issued_session(result: dict[str, Any]) -> dict[str, Any]:
    """Write the one-time session credential to an owner-only file, never stdout."""
    data = result.get("data")
    if not isinstance(data, dict):
        return result
    token = data.pop("token", None)
    session_id = data.get("session_id")
    if not isinstance(token, str) or not isinstance(session_id, str):
        return result
    base = Path(os.environ.get("ARC_SESSION_DIR") or
                os.environ.get("XDG_RUNTIME_DIR") or
                "~/.local/state/arc/sessions").expanduser()
    try:
        base.mkdir(parents=True, mode=0o700, exist_ok=True)
        base.chmod(0o700)
        path = base / session_id
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
        data["credential_file"] = str(path)
        data["credential_hint"] = "pass this path with --session-file; delete it after revocation"
    except OSError as exc:
        result.update(ok=False, state="failed", error=f"session credential delivery failed: {exc}")
    return result


def main(surface: str, argv: list[str] | None = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    json_mode = False; dry_run = False; yes = False; autonomous = False; watch = 0
    output_fmt: str | None = None; query: str | None = None; quiet = False; verbose = False
    approval_id: str | None = None; model: str | None = None; session_token: str | None = None
    session_file: str | None = None
    # Global flags may appear ANYWHERE (before or after the command); `--` ends flag parsing.
    cmd_words: list[str] = []
    i = 0
    while i < len(words):
        flag = words[i]
        def _val(name: str) -> str | None:
            if i + 1 >= len(words):
                print(f"{surface}: {name} requires a value", file=sys.stderr)
                return None
            return words[i + 1]
        if flag == "--":
            cmd_words.extend(words[i + 1:]); break
        elif flag == "--json": output_fmt = "json"; i += 1
        elif flag == "--jsonl": output_fmt = "jsonl"; i += 1
        elif flag in ("--output", "-o"):
            v = _val(flag)
            if v is None: return 2
            output_fmt = v.lower(); i += 2
        elif flag == "--query":
            v = _val(flag)
            if v is None: return 2
            query = v; i += 2
        elif flag in ("--quiet", "-q"): quiet = True; i += 1
        elif flag in ("--verbose", "-v"): verbose = True; i += 1
        elif flag == "--dry-run": dry_run = True; i += 1
        elif flag == "--yes": yes = True; i += 1
        elif flag == "--autonomous": autonomous = True; i += 1
        elif flag == "--approval":
            v = _val(flag);  approval_id = v
            if v is None: return 2
            i += 2
        elif flag == "--model":
            v = _val(flag);  model = v
            if v is None: return 2
            i += 2
        elif flag == "--session":
            v = _val(flag);  session_token = v
            if v is None: return 2
            i += 2
        elif flag == "--session-file":
            v = _val(flag); session_file = v
            if v is None: return 2
            i += 2
        elif flag == "--watch":
            v = _val(flag)
            if v is None: return 2
            if not str(v).lstrip("-").isdigit():
                print(f"{surface}: --watch requires an integer seconds value", file=sys.stderr); return 2
            watch = max(1, int(v)); i += 2
        elif flag in ("--help", "-h"): _usage(surface); return 0
        elif flag == "--version": print(__version__); return 0
        elif flag.startswith("--") and not cmd_words:
            print(f"{surface}: unknown option {flag}", file=sys.stderr); return 2
        else:
            cmd_words.append(flag); i += 1
    words = cmd_words
    if session_file:
        try:
            session_token = _read_session_file(session_file)
        except ValueError as exc:
            print(f"{surface}: {exc}", file=sys.stderr)
            return 2
    json_mode = output_fmt == "json"   # dispatch still takes this; render() owns final formatting
    if not words or words[0] in ("help", "-h"):
        _usage(surface); return 0
    try:
        reg = Registry.load(os.environ.get("ARC_REGISTRY"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"{surface}: registry unavailable: {exc}", file=sys.stderr); return 7
    if words[0] in GENERIC_ALIASES:            # ergonomic shortcuts on both surfaces
        _target = GENERIC_ALIASES[words[0]]
        if words[:len(_target)] != _target:    # don't double-expand when the full path is already typed
            words = _target + words[1:]
    if surface == "jr":
        if words[0] == "arc":
            words.pop(0); match_surface = "arc"
        elif words[0] in JR_ALIASES:
            words = JR_ALIASES[words[0]] + words[1:]; match_surface = "jr"
            if words[:3] == ["finding", "list", "list"]:
                words.pop(2)
        else:
            # Forever-expansive routing: any first word that is a real jr/both-surface
            # command noun routes to the registry; anything else is a natural-language
            # prompt to Junior. Derived from the registry itself, so EVERY command we add
            # (now or in the future) is reachable on the jr surface with zero code changes.
            jr_nouns = {c.words[0] for c in reg.commands
                        if c.words and ("jr" in c.surfaces or "both" in c.surfaces)}
            if words[0] not in jr_nouns:
                # An ARC-only noun (e.g. `surface`, `captain`) typed on the jr surface must NOT
                # be fed to the LLM — a model-backed Junior would consume its own hallucination as
                # if it were governed output. Route it explicitly and tell Junior the real command.
                arc_nouns = {c.words[0] for c in reg.commands
                             if c.words and ("arc" in c.surfaces or "both" in c.surfaces)}
                if words[0] in arc_nouns:
                    print(f"jr: '{words[0]}' is an ARC-surface command — run it via "
                          f"`jr-spine arc {' '.join(words)}` (or `arc-spine {' '.join(words)}`)",
                          file=sys.stderr)
                    return 2
                words = ["junior", "prompt"] + words
            match_surface = "jr"
    else: match_surface = "arc"
    cmd, rest = reg.match(words, match_surface)
    if not cmd:
        print(f"{surface}: unknown command: {' '.join(words)}", file=sys.stderr)
        near = _did_you_mean(words, reg, match_surface)
        if near:
            print("did you mean:", file=sys.stderr)
            for path in near: print(f"  {surface}-spine {path}", file=sys.stderr)
        return 2
    # --watch N: live-refresh, but only for observe commands (never re-run a mutation).
    if watch and cmd.effect != "observe":
        print(f"{surface}: --watch only applies to observe commands ({cmd.path} is {cmd.effect})", file=sys.stderr)
        watch = 0
    if watch:
        import time
        try:
            while True:
                rc, result = dispatch(cmd, rest, reg, dry_run, yes, json_mode,
                                      approval_id=approval_id, model=model, autonomous=autonomous,
                                      session_token=session_token)
                result = scrub_obj(result)
                sys.stdout.write("\033[2J\033[H")
                print(f"# {surface} watch · {' '.join(words)} · every {watch}s · ctrl-c to stop\n")
                render(result, output_fmt, query, quiet, verbose)
                time.sleep(watch)
        except KeyboardInterrupt:
            print(); return 0
    rc, result = dispatch(cmd, rest, reg, dry_run, yes, json_mode,
                          approval_id=approval_id, model=model, autonomous=autonomous,
                          session_token=session_token)
    if cmd.id == "identity.session.issue":
        result = _deliver_issued_session(result)
    # Final scrub net: nothing printed to a terminal or piped to a file may carry a secret,
    # regardless of which provider produced it (e.g. an env-var / secret dump in stdout).
    result = scrub_obj(result)
    render(result, output_fmt, query, quiet, verbose)
    return rc


def _did_you_mean(words: list[str], reg, surface: str, limit: int = 6) -> list[str]:
    """Fuzzy suggestions for an unknown command. Substring first (a typo's root often
    survives), then difflib on full paths and on the leading noun — so `seed list` finds
    `seat list` and `deployy` finds `deploy ...` instead of silence."""
    import difflib
    typed = " ".join(words)
    paths = [c.path for c in reg.commands if surface in c.surfaces or "both" in c.surfaces]
    subs = [p for p in paths if words and words[0] in p.split()[0]]
    fuzzy = difflib.get_close_matches(typed, paths, n=limit, cutoff=0.5)
    nouns = sorted({p.split()[0] for p in paths})
    noun_hits = difflib.get_close_matches(words[0], nouns, n=3, cutoff=0.55) if words else []
    noun_paths = [p for n in noun_hits for p in paths if p.split()[0] == n]
    seen, out = set(), []
    for p in subs + fuzzy + noun_paths:
        if p not in seen:
            seen.add(p); out.append(p)
        if len(out) >= limit: break
    return out


def arc_main() -> None:
    raise SystemExit(main("arc"))


def jr_main() -> None:
    raise SystemExit(main("jr"))
