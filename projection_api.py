#!/usr/bin/env python3
"""Local authenticated Factory OS projection API.

It deliberately binds only to loopback.  A future authenticated product API may
proxy it, but mobile/watch clients must never receive direct server access.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sys
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from arc_cli.state import StateStore
from arc_cli.library import LibraryStore
from arc_cli.redact import scrub_obj

SNAPSHOT = Path(os.environ.get("ARC_DATA_PLANE_SNAPSHOT", "/srv/home-cloud/arc/data-plane.json"))


def _snapshot() -> dict:
    try: return json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        # The kind of failure only: messages carry paths and parser excerpts.
        return {"schema": "arc.data-plane/v1", "available": False, "error": type(exc).__name__, "sources": []}


def loopback_host(host: str) -> str:
    """The bind address, which must be a loopback address. A remote client reaches the
    projection only through an authenticated proxy that terminates TLS."""
    try:
        if host == "localhost" or ipaddress.ip_address(host).is_loopback:
            return host
    except ValueError:
        pass
    raise ValueError(f"ARC_PROJECTION_HOST must be a loopback address, not {host!r}")


class Handler(BaseHTTPRequestHandler):
    server_version = "ARCProjection/1"
    timeout = 15  # a client that stalls mid-request does not keep a thread forever

    def _host_allowed(self) -> bool:
        # Only loopback names, so a web page that rebinds its own name to 127.0.0.1 cannot
        # make the browser talk to this API on its behalf.
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            name = host[1:host.find("]")] if "]" in host else ""
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        try:
            return name == "localhost" or ipaddress.ip_address(name).is_loopback
        except ValueError:
            return False

    def log_message(self, _fmt: str, *_args: object) -> None:
        return  # request details belong in the ARC audit path, not stderr

    def _actor(self) -> dict | None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "): return None
        token = header[7:].strip()
        if not token: return None
        store = StateStore()
        try: return store.resolve_session(token)
        finally: store.close()

    def _send(self, status: int, value: dict) -> None:
        raw = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def _authorized(self) -> dict | None:
        actor = self._actor()
        if not actor:
            self._send(HTTPStatus.UNAUTHORIZED, {"error": "valid short-lived ARC session required"})
        return actor

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._send(HTTPStatus.MISDIRECTED_REQUEST, {"error": "unexpected Host"}); return
        actor = self._authorized()
        if not actor: return
        parsed = urlparse(self.path); params = parse_qs(parsed.query)
        try:
            self._route(actor, parsed, params)
        except (ValueError, KeyError):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "bad request"})
        except Exception as exc:  # never a traceback or message to the client
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": type(exc).__name__})

    def _route(self, actor: dict, parsed, params: dict) -> None:
        if parsed.path == "/v1/snapshot":
            self._send(HTTPStatus.OK, {"schema": "arc.projection/v1", "actor": {"id": actor["id"], "role": actor["role"]}, "snapshot": _snapshot()}); return
        if parsed.path == "/v1/events":
            limit = min(max(int(params.get("limit", ["50"])[0]), 1), 200)
            store = StateStore()
            try: rows = store.events(limit=limit)
            finally: store.close()
            self._send(HTTPStatus.OK, {"schema": "arc.projection-events/v1", "events": scrub_obj(rows)}); return
        if parsed.path == "/v1/library":
            store = LibraryStore()
            try: payload = store.inventory()
            finally: store.close()
            self._send(HTTPStatus.OK, {"schema": "arc.projection-library/v3", "library": payload}); return
        if parsed.path == "/v1/library/search":
            entity_type = params.get("type", [None])[0]
            query = params.get("q", [""])[0][:500]
            store = LibraryStore()
            try: rows = store.search(entity_type, query)
            finally: store.close()
            self._send(HTTPStatus.OK, {"schema": "arc.projection-library/v3", "results": rows,
                                      "count": len(rows)}); return
        if parsed.path == "/v1/stream":
            # Bounded SSE: one snapshot + five 10-second heartbeats. Clients reconnect;
            # no permanently pinned worker/thread and no raw log streaming.
            self.send_response(HTTPStatus.OK); self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store"); self.send_header("Connection", "keep-alive"); self.end_headers()
            for _ in range(6):
                payload = json.dumps(_snapshot(), separators=(",", ":"))
                self.wfile.write(f"event: snapshot\ndata: {payload}\n\n".encode()); self.wfile.flush(); time.sleep(10)
            return
        self._send(HTTPStatus.NOT_FOUND, {"error": "unknown projection route"})


if __name__ == "__main__":
    try:
        host = loopback_host(os.environ.get("ARC_PROJECTION_HOST", "127.0.0.1"))
    except ValueError as exc:
        print(f"projection_api: {exc}", file=sys.stderr)
        raise SystemExit(2)
    port = int(os.environ.get("ARC_PROJECTION_PORT", "8787"))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
