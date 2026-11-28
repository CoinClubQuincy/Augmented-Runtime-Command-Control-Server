"""Opt-in NetRunner gateway, v1 read-only. Bind loopback behind an authenticated TLS proxy."""
from __future__ import annotations

import argparse
import hmac
import json
import os
from pathlib import Path
import stat
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "netrunner.arc/v1"
MAX_RESPONSE = 128 * 1024
CAPABILITIES = {
    "system.status": ("system", "status"),
    "system.inventory": ("system", "inventory"),
    "storage.status": ("storage", "status"),
    "service.list": ("service", "list"),
    "vm.list": ("vm", "list"),
    "container.list": ("container", "list"),
    "toolchain.status": ("toolchain", "status"),
    "security.status": ("security", "status"),
}


def read_private(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError("credential must be an owner-only regular file")
        value = handle.read(4097).strip()
    if not value or len(value) > 4096:
        raise ValueError("invalid credential")
    return value


def observe(capability: str, session_file: Path) -> dict:
    # Fixed paths only. Never interpret text from the model as a command.
    words = CAPABILITIES.get(capability)
    if words is None:
        raise ValueError("unsupported capability")
    from arc_cli.registry import Registry
    registry = Registry.load(os.environ.get("ARC_REGISTRY"))
    command, rest = registry.match(list(words), "arc")
    if not command or rest or command.id != capability or command.effect != "observe" or command.maturity != "operational":
        raise ValueError("registry no longer permits this observation")
    read_private(session_file)
    proc = subprocess.run(
        [str(ROOT / "bin" / "arc"), "--json", "--verbose", "--session-file", str(session_file), *words],
        cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
    )
    if len(proc.stdout) > MAX_RESPONSE:
        raise ValueError("response too large")
    if proc.returncode != 0:
        raise ValueError("Arc declined or failed the request")
    result = json.loads(proc.stdout)
    if (not isinstance(result, dict) or result.get("ok") is not True
            or result.get("schema") != "arc.result/v1" or result.get("command_id") != capability
            or not isinstance(result.get("request_id"), str) or not result["request_id"]):
        raise ValueError("Arc did not return a successful result")
    return result


def handler_for(token: str, session_file: Path, executor=observe):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(10)
            super().setup()

        def log_message(self, *_):
            # Never log authorization headers or returned infrastructure data.
            pass

        def reply(self, status, payload):
            data = json.dumps(payload, ensure_ascii=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied.encode(), ("Bearer " + token).encode()):
                return self.reply(401, {"schema": SCHEMA, "ok": False})
            if self.path == "/v1/capabilities":
                return self.reply(200, {"schema": SCHEMA, "ok": True,
                    "capabilities": [{"id": key, "effect": "observe"} for key in sorted(CAPABILITIES)]})
            capability = "system.status" if self.path == "/v1/status" else (
                self.path.removeprefix("/v1/observe/") if self.path.startswith("/v1/observe/") else "")
            if capability not in CAPABILITIES:
                return self.reply(404, {"schema": SCHEMA, "ok": False})
            try:
                result = executor(capability, session_file)
            except (OSError, ValueError, subprocess.SubprocessError, TypeError):
                return self.reply(503, {"schema": SCHEMA, "ok": False, "error": "Arc observation unavailable"})
            self.reply(200, {"schema": SCHEMA, "ok": True, "capability": capability, "result": result})

        def do_POST(self):
            self.reply(405, {"schema": SCHEMA, "ok": False})

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--session-file", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    token = read_private(args.token_file)
    if len(token) < 32 or any(c.isspace() for c in token):
        parser.error("gateway token must be at least 32 non-whitespace characters")
    read_private(args.session_file)
    with HTTPServer(("127.0.0.1", args.port), handler_for(token, args.session_file)) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
