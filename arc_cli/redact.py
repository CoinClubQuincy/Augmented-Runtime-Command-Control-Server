#!/usr/bin/env python3
"""Universal secret-scrubbing for the whole box.

No key of any type must ever reach a log, a ledger, an output stream, a replay, or a
history entry. This module is the single, shared scrubber every writer on the machine
runs through — imported by the spine ledger, Junior's ledger, the orchestrator logs, and
usable at the shell as a stdin->stdout filter (`arc-redact`) so ANY command's output can be
piped clean before it is written anywhere.

The pattern registry is EVER-EXPANDING:
  * a broad built-in set below (specific -> generic ordering), plus
  * patterns loaded at runtime from redaction-patterns.json (next to this file, or
    $ARC_REDACTION_PATTERNS), so the list grows to cover new key types with NO code change.

Zero third-party dependencies (stdlib only) so it can be imported or vendored anywhere.
"""
from __future__ import annotations

import json
import os
import re
import sys
from typing import Any

_R = "[REDACTED:{name}]"

# (name, regex, replacement). Order matters: most-specific first, generic keyed-assignment last.
# Replacements NEVER echo any portion of the matched secret. Where a group is preserved
# (e.g. the key name in an assignment, the user in a URL), it is a NON-secret context group.
_BUILTIN_SPECS: list[tuple[str, str, str]] = [
    # --- cloud provider credentials ---
    ("aws-access-key-id", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{12,20}\b", _R.format(name="aws-access-key-id")),
    ("aws-secret-access-key", r"(?i)(aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret)\b(\s*[:=]\s*)(['\"]?)[A-Za-z0-9/+]{40}(['\"]?)", r"\1\2\3" + _R.format(name="aws-secret-access-key") + r"\4"),
    ("aws-session-token", r"(?i)(aws[_-]?session[_-]?token)\b(\s*[:=]\s*)(['\"]?)[A-Za-z0-9/+=]{100,}(['\"]?)", r"\1\2\3" + _R.format(name="aws-session-token") + r"\4"),
    ("gcp-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b", _R.format(name="gcp-api-key")),
    ("gcp-oauth-token", r"\bya29\.[0-9A-Za-z_\-]{20,}\b", _R.format(name="gcp-oauth-token")),
    ("gcp-sa-private-key-id", r"(\"private_key_id\"\s*:\s*\")[a-f0-9]{40}(\")", r"\1" + _R.format(name="gcp-sa-private-key-id") + r"\2"),
    ("azure-storage-key", r"(?i)(accountkey)(\s*=\s*)[A-Za-z0-9/+]{80,}={0,2}", r"\1\2" + _R.format(name="azure-storage-key")),
    # --- source / package / SaaS tokens ---
    ("github-token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b", _R.format(name="github-token")),
    ("github-pat-fine", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b", _R.format(name="github-pat")),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", _R.format(name="gitlab-token")),
    ("slack-token", r"\bxox[baprse]-[A-Za-z0-9-]{10,}\b", _R.format(name="slack-token")),
    ("slack-webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+", _R.format(name="slack-webhook")),
    ("stripe-key", r"\b[rsp]k_(?:live|test)_[A-Za-z0-9]{20,}\b", _R.format(name="stripe-key")),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b", _R.format(name="npm-token")),
    ("pypi-token", r"\bpypi-[A-Za-z0-9_\-]{50,}\b", _R.format(name="pypi-token")),
    ("sendgrid-key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", _R.format(name="sendgrid-key")),
    ("twilio-sid-key", r"\b(?:SK|AC)[0-9a-fA-F]{32}\b", _R.format(name="twilio-key")),
    ("openai-anthropic-key", r"\bsk-(?:ant-|proj-|live-)?[A-Za-z0-9_\-]{20,}\b", _R.format(name="model-api-key")),
    ("google-refresh", r"\b1//[0-9A-Za-z_\-]{30,}\b", _R.format(name="google-refresh-token")),
    # --- crypto material / structured tokens ---
    ("private-key-block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----", _R.format(name="private-key")),
    ("ssh-public-with-priv", r"\bssh-(?:rsa|ed25519|dss) [A-Za-z0-9+/]{100,}={0,3}", _R.format(name="ssh-key")),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", _R.format(name="jwt")),
    ("bearer", r"(?i)\bbearer\s+[A-Za-z0-9._\-~+/]{16,}={0,2}", "bearer " + _R.format(name="bearer-token")),
    ("basic-auth-url", r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/@\s]+:)[^@/\s]{3,}(@)", r"\1" + _R.format(name="url-password") + r"\2"),
    # --- generic keyed assignment (the broad net): keep the key name, redact the value ---
    ("keyed-secret", r"(?i)\b(pass(?:word|phrase|wd)?|pwd?|psw|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential[s]?|auth[_-]?token|session[_-]?token|encryption[_-]?key|signing[_-]?key|passphrase)\b(\s*[:=]\s*)(['\"]?)([^\s'\";,}{]{4,})(['\"]?)", r"\1\2\3" + _R.format(name="keyed-secret") + r"\5"),
]

# Field names whose VALUES are always redacted wholesale in structured (dict) data.
_SECRET_KEYS = {
    "token", "secret", "session_token", "password", "passphrase", "passwd", "pwd", "pw",
    "api_key", "apikey", "access_key", "secret_key", "secret_access_key", "private_key",
    "client_secret", "credential", "credentials", "auth", "authorization", "bearer",
    "aws_secret_access_key", "aws_session_token", "signing_key", "encryption_key",
}


def _load_extra() -> list[tuple[str, str, str]]:
    """Ever-expanding: merge patterns from the sidecar JSON file if present."""
    path = os.environ.get("ARC_REDACTION_PATTERNS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "redaction-patterns.json")
    specs: list[tuple[str, str, str]] = []
    try:
        with open(path) as fh:
            for row in json.load(fh):
                name = row["name"]; pat = row["pattern"]
                repl = row.get("replacement", _R.format(name=name))
                specs.append((name, pat, repl))
    except (OSError, ValueError, KeyError):
        pass
    return specs


def _compile() -> list[tuple[str, "re.Pattern[str]", str]]:
    out = []
    for name, pat, repl in _BUILTIN_SPECS + _load_extra():
        try:
            out.append((name, re.compile(pat), repl))
        except re.error:
            continue  # a bad custom pattern must never break the scrubber
    return out


_PATTERNS = _compile()


def reload_patterns() -> int:
    """Re-read the sidecar file (after adding a pattern). Returns active pattern count."""
    global _PATTERNS
    _PATTERNS = _compile()
    return len(_PATTERNS)


def scrub(text: str) -> str:
    """Redact every known secret shape from a string. Idempotent; never raises."""
    if not text:
        return text
    try:
        for _name, rx, repl in _PATTERNS:
            text = rx.sub(repl, text)
    except Exception:
        # Fail CLOSED for the value: if anything goes wrong, prefer over-redaction.
        return "[REDACTED:scrub-error]"
    return text


def scrub_obj(obj: Any) -> Any:
    """Recursively scrub any JSON-like structure. Dict values under a secret-named key are
    fully redacted; all strings anywhere are pattern-scrubbed."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in _SECRET_KEYS:
                out[k] = _R.format(name="secret-field")
            else:
                out[k] = scrub_obj(v)
        return out
    if isinstance(obj, list):
        return [scrub_obj(v) for v in obj]
    if isinstance(obj, str):
        return scrub(obj)
    return obj


def pattern_names() -> list[str]:
    return [n for n, _rx, _r in _PATTERNS]


_SELFTEST = [
    ("AKIAIOSFODNN7EXAMPLE", "aws-access-key-id"),
    ("ghp_" + "a" * 36, "github-token"),
    ("github_pat_" + "b" * 30, "github-pat"),
    ("xoxb-123456789012-abcdefABCDEF", "slack-token"),  # secret-scan: allow (redaction self-test fixture)
    ("AIza" + "c" * 35, "gcp-api-key"),
    ("sk-ant-" + "d" * 40, "model-api-key"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV1adQssw5c", "jwt"),  # secret-scan: allow (redaction self-test fixture)
    ('password = "hunter2secret"', "keyed-secret"),
    ("aws_secret_access_key=" + "E" * 40, "aws-secret-access-key"),
    ("postgres://user:supersecretpw@db:5432/x", "url-password"),  # secret-scan: allow (redaction self-test fixture)
    ("sk_live_" + "f" * 24, "stripe-key"),
]


def _selftest() -> int:
    failed = 0
    for raw, expect in _SELFTEST:
        got = scrub(raw)
        ok = ("REDACTED" in got) and (raw not in got)
        print(f"  {'ok ' if ok else 'FAIL'}  {expect:22} <- {raw[:34]!r}")
        if not ok:
            failed += 1
    print(f"\n{len(_SELFTEST) - failed}/{len(_SELFTEST)} patterns scrub cleanly; {len(_PATTERNS)} patterns active")
    return failed


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--self-test":
        return 1 if _selftest() else 0
    if argv and argv[0] == "--list":
        print("\n".join(pattern_names())); return 0
    if len(argv) >= 3 and argv[0] == "--add-pattern":
        # ever-expanding at the shell: arc-redact --add-pattern <name> <regex> [replacement]
        path = os.environ.get("ARC_REDACTION_PATTERNS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "redaction-patterns.json")
        try:
            data = json.load(open(path)) if os.path.exists(path) else []
        except ValueError:
            data = []
        row = {"name": argv[1], "pattern": argv[2]}
        if len(argv) >= 4:
            row["replacement"] = argv[3]
        re.compile(argv[2])  # validate before persisting
        data.append(row)
        json.dump(data, open(path, "w"), indent=2)
        print(f"added pattern '{argv[1]}'; {reload_patterns()} active")
        return 0
    # default: stdin -> scrubbed stdout (the universal shell filter)
    sys.stdout.write(scrub(sys.stdin.read()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
