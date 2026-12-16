"""Opt-in NetRunner gateway, v1 read-only. Bind loopback behind an authenticated TLS proxy."""
from __future__ import annotations

import argparse
import hmac
import time
import threading
import json
import os
from pathlib import Path
import stat
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
    "backup.status": ("backup", "status"),
    "storage.mounts": ("storage", "mounts"),
    "storage.devices": ("storage", "devices"),
    "package.list": ("package", "list"),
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
    from arc_cli.procenv import child_env
    from arc_cli.registry import Registry
    registry = Registry.load(os.environ.get("ARC_REGISTRY"))
    command, rest = registry.match(list(words), "arc")
    if not command or rest or command.id != capability or command.effect != "observe" or command.maturity != "operational":
        raise ValueError("registry no longer permits this observation")
    read_private(session_file)
    proc = subprocess.run(
        [str(ROOT / "bin" / "arc"), "--json", "--verbose", "--session-file", str(session_file), *words],
        cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
        env=child_env(arc_config=True),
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


class TokenSource:
    """The current gateway token, re-read at most every ``ttl`` seconds so a rotated token takes
    effect without a restart. If the token cannot be read, nothing authenticates (fail closed)."""

    def __init__(self, load, ttl: float = 5.0):
        self.load, self.ttl = load, ttl
        self.lock = threading.Lock()
        self.value, self.at = None, float("-inf")

    def __call__(self):
        with self.lock:
            if time.monotonic() - self.at >= self.ttl:
                try:
                    value = self.load()
                    self.value = value if len(value) >= 32 and not any(c.isspace() for c in value) else None
                except Exception:  # unreadable, revoked or broker down: authenticate nothing
                    self.value = None
                self.at = time.monotonic()
            return self.value


class BoundedServer(ThreadingHTTPServer):
    """One thread per request, at most ``limit`` at once; extra connections get a quick 503,
    so one slow observation cannot stall the gateway and many cannot exhaust the host."""

    daemon_threads = True
    limit = 8

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(self.limit)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def handler_for(token, session_file: Path, executor=observe, jobs=None):
    current = token if callable(token) else (lambda: token)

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

        def authenticated(self):
            supplied = self.headers.get("Authorization", "")
            expected = current()
            if not expected:
                hmac.compare_digest(supplied.encode(), b"Bearer " + b"\0" * 32)
                return False
            return hmac.compare_digest(supplied.encode(), ("Bearer " + expected).encode())

        def do_GET(self):
            if not self.authenticated():
                return self.reply(401, {"schema": SCHEMA, "ok": False})
            if jobs is not None and self.path.startswith("/v1/events/"):
                cursor = self.path.removeprefix("/v1/events/")
                if not cursor.isascii() or not cursor.isdecimal() or len(cursor) > 19:
                    return self.reply(400, {"schema": SCHEMA, "ok": False})
                try:
                    feed = jobs.events(int(cursor))
                except ValueError:
                    return self.reply(400, {"schema": SCHEMA, "ok": False})
                return self.reply(200, {"schema": SCHEMA, "ok": True, **feed})
            if jobs is not None and self.path == "/v1/jobs":
                return self.reply(200, {"schema": SCHEMA, "ok": True, "jobs": jobs.recent()})
            if jobs is not None and self.path.startswith("/v1/jobs/"):
                try:
                    job = jobs.get(self.path.removeprefix("/v1/jobs/"))
                except (ValueError, KeyError):
                    return self.reply(404, {"schema": SCHEMA, "ok": False})
                return self.reply(200, {"schema": SCHEMA, "ok": True, "job": job})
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
            if jobs is None:
                return self.reply(405, {"schema": SCHEMA, "ok": False})
            if not self.authenticated():
                return self.reply(401, {"schema": SCHEMA, "ok": False})
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 < length <= 2048:
                    raise ValueError("invalid body length")
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError("invalid body")
                if self.path == "/v1/jobs" and set(body) == {"capability", "request_id"}:
                    capability = body["capability"]
                    if not isinstance(capability, str) or capability not in CAPABILITIES:
                        raise ValueError("invalid capability")
                    job = jobs.submit(capability, body["request_id"])
                elif self.path == "/v1/jobs/cancel" and set(body) == {"id"}:
                    job = jobs.cancel(body["id"])
                else:
                    return self.reply(404, {"schema": SCHEMA, "ok": False})
            except (ValueError, TypeError, AttributeError, KeyError):
                return self.reply(400, {"schema": SCHEMA, "ok": False})
            return self.reply(200, {"schema": SCHEMA, "ok": True, "job": job})

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--token-file", type=Path, help="owner-only file holding the gateway token")
    source.add_argument("--token-key", help="name of the gateway token in the ARC Key Service (preferred)")
    parser.add_argument("--session-file", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--jobs-directory", type=Path, help="Optional private directory for durable observation jobs")
    args = parser.parse_args()
    if args.token_key:
        from arc_cli.broker import host_keys
        from arc_cli.keyservice import KeyService
        keys = host_keys("netrunner-gateway") or KeyService()
        load = lambda: keys.get(args.token_key, actor="process:netrunner-gateway").decode("utf-8").strip()  # noqa: E731
    else:
        load = lambda: read_private(args.token_file)  # noqa: E731
    token = TokenSource(load)
    if token() is None:
        parser.error("gateway token must be at least 32 non-whitespace characters")
    read_private(args.session_file)
    jobs = None
    if args.jobs_directory:
        from .jobs import ObservationJobs
        jobs = ObservationJobs(args.jobs_directory, observe, args.session_file)
    try:
        with BoundedServer(("127.0.0.1", args.port), handler_for(token, args.session_file, jobs=jobs)) as server:
            server.serve_forever()
    finally:
        if jobs is not None:
            jobs.close()


if __name__ == "__main__":
    main()
