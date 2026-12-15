"""An AIP 0.1 client for ARC Desktop and other human-facing ARC surfaces (interop/aip/README.md).

ARC Desktop is a control surface, not a control authority. Everything it shows comes from an AIP
runtime through this client, and everything it changes goes through the runtime's AIP endpoints,
so the runtime keeps sole ownership of objectives, plans, approvals, events and evidence. Closing
the Desktop changes nothing on the runtime.

The client trusts nothing it receives:

- Transport. Plain HTTP is accepted only for a loopback runtime (an SSH tunnel, or a runtime on
  this machine); anything else must be HTTPS. Redirects are never followed, so a bearer token is
  never replayed to another origin. Every endpoint, and every artifact ``href``, must resolve to
  the runtime's own origin.
- Content. Every response is validated against the AIP 0.1 schemas before it is returned; a
  response that does not validate is an error, not a partial result. Responses are size-limited.
- Artifacts. Downloaded bytes must match the artifact's declared size and ``sha256`` (rule R9).
- Events. ``seq`` must start at 1 and rise by exactly 1 (rule R8); a gap or rewrite is reported.

The bearer token is obtained from a callable for each request and is never stored on the client
object, included in an exception, or written to a log.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop" / "aip" / "tools"))
from aip_validate import validate  # noqa: E402

from .redact import scrub

PROTOCOL_VERSION = "0.1"
MAX_RESPONSE = 8 * 1024 * 1024
MAX_ARTIFACT = 64 * 1024 * 1024
TIMEOUT = 15
TERMINAL = frozenset({"verified", "failed", "cancelled"})


class AIPError(RuntimeError):
    """A refused request, an unreachable runtime, or a response that broke the protocol.

    ``status`` is the HTTP status (0 when no response arrived) and ``code`` the AIP error code, or
    ``protocol`` when the runtime's response itself was invalid.
    """

    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{code}: {message}" if code else message)
        self.status, self.code, self.message = status, code, message


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib hook
        return None


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_origin(base: str) -> str:
    """The runtime origin (scheme://host[:port]) for ``base``; refuses unsafe transports."""
    parts = urllib.parse.urlsplit(base.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AIPError(0, "invalid", "give the runtime as http(s)://host[:port]")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise AIPError(0, "invalid", "the runtime address carries no credentials, query or fragment")
    if parts.scheme == "http" and not _loopback(parts.hostname):
        raise AIPError(0, "invalid", "plain HTTP is accepted only for a loopback runtime; use HTTPS or an SSH tunnel")
    return f"{parts.scheme}://{parts.netloc}"


@dataclass(frozen=True)
class EventPage:
    events: list
    next: str
    gaps: list  # (expected seq, received seq) pairs; empty when rule R8 holds


class AIPClient:
    """One runtime, one credential. ``token`` is a callable so the secret is fetched per request."""

    def __init__(self, base: str, token: Callable[[], str], timeout: float = TIMEOUT):
        self.origin = check_origin(base)
        self._token = token
        self.timeout = timeout
        # Do not forward runtime credentials through an ambient proxy.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        self.manifest: dict | None = None
        self._endpoints: dict[str, str] = {}

    def __repr__(self) -> str:
        return f"AIPClient({self.origin!r})"

    # ---- transport --------------------------------------------------------------------------
    def _url(self, path: str) -> str:
        url = urllib.parse.urljoin(self.origin + "/", path)
        if check_origin_of(url) != self.origin:
            raise AIPError(0, "protocol", "the runtime pointed outside its own origin")
        return url

    def _request(self, method: str, path: str, body: dict | None = None, auth: bool = True,
                 limit: int = MAX_RESPONSE, accept: str = "application/json") -> tuple[int, bytes, str]:
        headers = {"Accept": accept}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = "Bearer " + self._token()
        req = urllib.request.Request(self._url(path), data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.status, _read_limited(resp, limit), resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            try:
                if 300 <= e.code < 400:
                    raise AIPError(e.code, "protocol", "the runtime answered with a redirect, which is never followed") from None
                raise _refusal(e.code, _read_limited(e, 65536)) from None
            finally:
                e.close()
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise AIPError(0, "unreachable", scrub(f"{type(reason).__name__}: {reason}")[:300]) from None

    def _json(self, method: str, path: str, body: dict | None = None, auth: bool = True) -> dict:
        _, raw, _ = self._request(method, path, body, auth)
        try:
            value = json.loads(raw)
        except ValueError:
            raise AIPError(0, "protocol", "the runtime sent a body that is not JSON") from None
        if not isinstance(value, dict):
            raise AIPError(0, "protocol", "the runtime sent JSON that is not an object")
        return value

    @staticmethod
    def _valid(kind: str, value, where: str):
        problems = validate(kind, value)
        if problems:
            raise AIPError(0, "protocol", f"invalid {kind} in {where}: {problems[0]}")
        return value

    # ---- discovery --------------------------------------------------------------------------
    def connect(self) -> dict:
        """Reads and checks the manifest. Needs no credential."""
        manifest = self._valid("manifest", self._json("GET", "/.well-known/aip.json", auth=False), "the manifest")
        if manifest.get("protocol") != "aip" or manifest.get("version") != PROTOCOL_VERSION:
            raise AIPError(0, "protocol", f"this client speaks AIP {PROTOCOL_VERSION}")
        endpoints = {}
        for name, path in manifest["endpoints"].items():
            endpoints[name] = urllib.parse.urlsplit(self._url(path)).path  # refuses another origin
        self.manifest, self._endpoints = manifest, endpoints
        return manifest

    def _endpoint(self, name: str) -> str:
        if not self._endpoints:
            self.connect()
        return self._endpoints[name]

    def capabilities(self) -> list[dict]:
        out = self._json("GET", self._endpoint("capabilities"))
        return [self._valid("capability", c, "capabilities") for c in _list(out, "capabilities")]

    def session(self) -> dict | None:
        """The calling credential as the runtime sees it, or None if the runtime does not offer it.

        Draft extension (docs/proposals/AIP-0.2-DESKTOP-EXTENSIONS.md §1). AIP 0.1's manifest cannot
        declare it, so the client probes ``<base>/session`` beside the objectives endpoint.
        """
        base = self._endpoint("objectives").rsplit("/", 1)[0]
        try:
            out = self._json("GET", f"{base}/session")
        except AIPError as e:
            if e.status in (404, 501):
                return None
            raise
        shape = {"client_id": str, "name": str, "principal": str, "scopes": list, "expires_at": str}
        if set(out) != set(shape) or not all(isinstance(out[k], t) for k, t in shape.items()) \
                or not all(isinstance(x, str) for x in out["scopes"]):
            raise AIPError(0, "protocol", "the runtime's session description is malformed")
        return out

    # ---- objectives -------------------------------------------------------------------------
    def objectives(self) -> list[dict]:
        out = self._json("GET", self._endpoint("objectives"))
        return [self._valid("objective", o, "the objective list") for o in _list(out, "objectives")]

    def objective(self, oid: str) -> dict:
        value = self._valid("objective", self._json("GET", self._objective_path(oid)), "an objective")
        if value["id"] != oid:
            raise AIPError(0, "protocol", "the runtime returned a different objective")
        return value

    def submit(self, request: dict) -> dict:
        self._valid("objective-request", request, "this request")
        return self._valid("objective", self._json("POST", self._endpoint("objectives"), request), "the submission reply")

    def cancel(self, oid: str) -> dict:
        value = self._valid("objective", self._json("POST", self._objective_path(oid) + "/cancel", {}), "the cancel reply")
        if value["id"] != oid:
            raise AIPError(0, "protocol", "the runtime returned a different objective for cancellation")
        return value

    def decide(self, oid: str, approval_id: str, decision: str, request_hash: str) -> dict:
        """Sends one approval decision for exactly ``request_hash`` (rule R4)."""
        body = {"decision": decision, "request_hash": request_hash}
        self._valid("approval-decision", body, "this decision")
        _segment(approval_id)
        return self._valid("objective", self._json("POST", f"{self._objective_path(oid)}/approvals/{approval_id}", body), "the decision reply")

    def _objective_path(self, oid: str) -> str:
        return f"{self._endpoint('objectives')}/{_segment(oid)}"

    # ---- events, artifacts, evidence --------------------------------------------------------
    def events(self, oid: str, after: str | None = None, limit: int = 200, expect_seq: int | None = None) -> EventPage:
        query = urllib.parse.urlencode({k: v for k, v in (("after", after), ("limit", limit)) if v is not None})
        out = self._json("GET", f"{self._objective_path(oid)}/events?{query}")
        events = [self._valid("event", e, "the event list") for e in _list(out, "events")]
        nxt = out.get("next")
        if not isinstance(nxt, str):
            raise AIPError(0, "protocol", "an event page must carry a next cursor")
        if expect_seq is not None:
            expected = expect_seq
        else:
            expected = 1 if after is None else (events[0]["seq"] if events else 0)
        gaps = []
        for e in events:
            if e["objective_id"] != oid:
                raise AIPError(0, "protocol", "an event belongs to another objective")
            if e["seq"] != expected:
                gaps.append((expected, e["seq"]))
            expected = e["seq"] + 1
        return EventPage(events, nxt, gaps)

    def all_events(self, oid: str, page: int = 200) -> Iterator[EventPage]:
        after, seq = None, 1
        seen = {after}
        for _ in range(10000):
            got = self.events(oid, after, page, expect_seq=seq)
            if got.events and got.next in seen:
                raise AIPError(0, "protocol", "event cursor did not advance")
            yield got
            if not got.events:
                return
            seen.add(got.next)
            after, seq = got.next, got.events[-1]["seq"] + 1
        raise AIPError(0, "protocol", "event pagination exceeded the traversal limit")

    def artifacts(self, oid: str) -> list[dict]:
        out = self._json("GET", f"{self._objective_path(oid)}/artifacts")
        arts = [self._valid("artifact", a, "the artifact list") for a in _list(out, "artifacts")]
        for a in arts:
            if a["objective_id"] != oid:
                raise AIPError(0, "protocol", "an artifact belongs to another objective")
        return arts

    def artifact_bytes(self, artifact: dict) -> bytes:
        """The artifact's bytes, verified against its declared size and sha256 (rule R9)."""
        if artifact["bytes"] > MAX_ARTIFACT:
            raise AIPError(0, "too_large", f"artifacts over {MAX_ARTIFACT // (1024 * 1024)} MiB are not fetched")
        path = urllib.parse.urlsplit(self._url(artifact["href"]))
        _, raw, _ = self._request("GET", path.path + (f"?{path.query}" if path.query else ""), limit=artifact["bytes"] + 1, accept="*/*")
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if len(raw) != artifact["bytes"] or digest != artifact["sha256"]:
            raise AIPError(0, "protocol", "artifact bytes do not match the declared size and sha256")
        return raw

    def evidence(self, oid: str) -> list[dict]:
        out = self._json("GET", f"{self._objective_path(oid)}/evidence")
        ev = [self._valid("evidence", e, "the evidence list") for e in _list(out, "evidence")]
        for e in ev:
            if e["objective_id"] != oid:
                raise AIPError(0, "protocol", "evidence belongs to another objective")
        return ev


def check_origin_of(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _segment(value: str) -> str:
    if not value or not all(c.isalnum() or c in "-_." for c in value) or value in (".", ".."):
        raise AIPError(0, "invalid", "identifiers are letters, digits, dots, hyphens and underscores")
    return value


def _list(payload: dict, key: str) -> list:
    value = payload.get(key)
    if not isinstance(value, list):
        raise AIPError(0, "protocol", f"the runtime's reply has no {key} list")
    return value


def _read_limited(resp, limit: int) -> bytes:
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        raise AIPError(0, "too_large", "the runtime's reply exceeds this client's limit")
    return raw


def _refusal(status: int, raw: bytes) -> AIPError:
    try:
        err = json.loads(raw)["error"]
        code, message = str(err["code"])[:40], str(err["message"])
    except (ValueError, KeyError, TypeError):
        code, message = "error", f"HTTP {status}"
    return AIPError(status, code, scrub(message)[:500])
