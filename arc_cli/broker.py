"""ARC credential broker: the one process that can read ARC's secrets.

The broker runs under its own account (``arc-broker``) and is the only reader of the secret
backend:

    keyservice  the ARC Key Service vault (owner-only, owned by the broker account)
    openbao     an OpenBao server, reached with one AppRole per workload, so OpenBao's own
                policies enforce every grant a second time

ARC's runtime, timers and gateway are clients. Each connects to a Unix socket and asks for one
named secret on behalf of one workload. The kernel tells the broker which account is calling
(SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS and the BSDs); the broker checks that account
against the root-owned configuration and returns the value or a refusal. A compromised ARC
account therefore gets exactly the grants of the workloads it may act as, never the vault, a
vault token or another workload's secrets. Every decision is written to an HMAC-chained audit
log that never holds a value.

    arc-broker serve --config /etc/arc/broker.json
    arc-broker check --config /etc/arc/broker.json
    arc-broker verify-audit --config /etc/arc/broker.json

Configuration (root-owned, not group- or world-writable):

    {"version": 1,
     "backend": {"type": "keyservice", "vault": "/var/lib/arc-broker/keys"},
     "socket": "/run/arc-broker/broker.sock",
     "audit": "/var/lib/arc-broker/audit.jsonl",
     "rate_per_minute": 120,
     "workloads": {
       "library": {"accounts": ["arc"], "secrets": ["library-signing-key"], "ttl_seconds": 900},
       "netrunner-gateway": {"accounts": ["arc-gateway"], "secrets": ["netrunner-gateway-token"]}}}

An OpenBao backend is {"type": "openbao", "address": "https://127.0.0.1:8200", "mount": "arc",
"ca_file": "/etc/arc/openbao-ca.pem"}. Its AppRole role and secret ids arrive as systemd
encrypted credentials named ``openbao-<workload>.role-id`` and ``openbao-<workload>.secret-id``.
"""
from __future__ import annotations

import argparse
import base64
import collections
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import stat
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .keyservice import NAME as SECRET_NAME, KeyService, KeyServiceError

DEFAULT_CONFIG = Path("/etc/arc/broker.json")
DEFAULT_SOCKET = Path("/run/arc-broker/broker.sock")
MAX_REQUEST = 4096
MAX_TTL = 900  # 15 minutes
WORKLOAD = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
ACCOUNT = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\$?$")
GENESIS = "0" * 64


class BrokerError(KeyServiceError):
    """Raised to clients for any refusal; also a KeyServiceError so existing callers catch it."""


# ─── Configuration ─────────────────────────────────────────────────────────────────────────

def _read_root_config(path: Path, owner: int = 0) -> dict:
    """Read a root-owned file that no group or other account can write. Fails closed."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise BrokerError(f"broker configuration unreadable: {path}: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise BrokerError(f"broker configuration is not a regular file: {path}")
        if info.st_uid != owner or info.st_mode & 0o022:
            raise BrokerError(f"broker configuration must be owned by root and not group/world-writable: {path}")
        raw = handle.read(256 * 1024)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BrokerError(f"broker configuration is not valid JSON: {exc}") from None


def validate_config(config: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(config, dict):
        return ["configuration must be an object"]
    allowed = {"version", "backend", "socket", "audit", "rate_per_minute", "workloads"}
    errors += [f"unknown setting: {k}" for k in sorted(set(config) - allowed)]
    if config.get("version") != 1:
        errors.append("version must be 1")
    backend = config.get("backend")
    if not isinstance(backend, dict) or backend.get("type") not in {"keyservice", "openbao"}:
        errors.append("backend.type must be keyservice or openbao")
    elif backend["type"] == "openbao":
        try:
            _check_openbao_address(str(backend.get("address", "")))
        except BrokerError as exc:
            errors.append(str(exc))
    rate = config.get("rate_per_minute", 120)
    if not isinstance(rate, int) or not 1 <= rate <= 10_000:
        errors.append("rate_per_minute must be an integer from 1 to 10000")
    workloads = config.get("workloads")
    if not isinstance(workloads, dict) or not workloads:
        errors.append("workloads must name at least one workload")
        return errors
    for name, spec in workloads.items():
        if not WORKLOAD.match(name):
            errors.append(f"invalid workload name: {name!r}")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{name}: must be an object")
            continue
        errors += [f"{name}: unknown setting {k}" for k in sorted(set(spec) - {"accounts", "secrets", "ttl_seconds"})]
        accounts = spec.get("accounts")
        if not isinstance(accounts, list) or not accounts or not all(isinstance(a, str) and ACCOUNT.match(a) for a in accounts):
            errors.append(f"{name}: accounts must list one or more account names")
        elif "root" in accounts:
            errors.append(f"{name}: root is not a workload account")
        names = spec.get("secrets")
        if not isinstance(names, list) or not all(isinstance(s, str) and SECRET_NAME.match(s) for s in names):
            errors.append(f"{name}: secrets must list secret names")
        ttl = spec.get("ttl_seconds", MAX_TTL)
        if not isinstance(ttl, int) or not 1 <= ttl <= MAX_TTL:
            errors.append(f"{name}: ttl_seconds must be 1 to {MAX_TTL}")
    return errors


def load_config(path: Path = DEFAULT_CONFIG, owner: int = 0) -> dict:
    config = _read_root_config(Path(path), owner)
    errors = validate_config(config)
    if errors:
        raise BrokerError("broker configuration refused: " + "; ".join(errors))
    return config


# ─── Caller identity ───────────────────────────────────────────────────────────────────────

def peer_credentials(sock: socket.socket) -> tuple[int, int | None]:
    """(uid, pid) of the process at the other end of a Unix socket, as the kernel reports it."""
    if sys.platform.startswith("linux"):
        data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", data)
        return uid, pid
    if sys.platform == "darwin" or "bsd" in sys.platform:
        sol_local, local_peercred, local_peerpid = 0, 0x001, 0x002
        data = sock.getsockopt(sol_local, local_peercred, 76)  # struct xucred
        version, uid = struct.unpack_from("=II", data)
        if version != 0:
            raise BrokerError("unexpected peer credential format")
        try:
            pid = struct.unpack("=i", sock.getsockopt(sol_local, local_peerpid, 4))[0]
        except OSError:
            pid = None
        return uid, pid
    raise BrokerError("the broker needs a Unix platform with peer credentials")


def _account(uid: int) -> str | None:
    import pwd  # Unix only; the client side of this module also loads on Windows
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


# ─── Backends ──────────────────────────────────────────────────────────────────────────────

class KeyServiceBackend:
    """The ARC Key Service vault, owned by the broker account."""

    def __init__(self, vault: str | Path | None = None, service: KeyService | None = None):
        self.service = service or KeyService(Path(vault) if vault else None)

    def read(self, workload: str, name: str) -> tuple[bytes, int | None]:
        value = self.service.get(name, actor=f"broker:{workload}")
        version = next((r["version"] for r in self.service.list() if r["name"] == name), None)
        return value, version

    def exists(self, workload: str, name: str) -> bool:
        return any(r["name"] == name and not r.get("revoked") for r in self.service.list())


def _check_openbao_address(address: str) -> str:
    parsed = urllib.parse.urlsplit(address)
    if parsed.scheme == "https" and parsed.hostname:
        return address.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname:
        try:
            loopback = parsed.hostname == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = False
        if loopback:
            return address.rstrip("/")
    raise BrokerError("backend.address must be https://, or http:// on the loopback interface only")


class OpenBaoBackend:
    """OpenBao KV v2 under ``mount``, one AppRole login per workload.

    The broker never hands a token to a client. Tokens live in this process for at most their
    lease or 15 minutes, whichever is shorter, and are dropped and renewed by a fresh login.
    """

    def __init__(self, address: str, mount: str = "arc", ca_file: str | None = None,
                 credentials: Callable[[str], tuple[str, str]] | None = None,
                 clock: Callable[[], float] = time.monotonic, timeout: float = 10.0):
        self.address = _check_openbao_address(address)
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", mount):
            raise BrokerError("invalid OpenBao mount")
        self.mount = mount
        self.clock = clock
        self.timeout = timeout
        self._credentials = credentials or self._systemd_credentials
        handlers: list[Any] = []
        if self.address.startswith("https://"):
            import ssl
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
        # No proxy, no redirects to anywhere else: the backend is one fixed address.
        handlers += [urllib.request.ProxyHandler({}), _NoRedirect()]
        self._opener = urllib.request.build_opener(*handlers)
        self._tokens: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _systemd_credentials(workload: str) -> tuple[str, str]:
        directory = os.environ.get("CREDENTIALS_DIRECTORY")
        if not directory:
            raise BrokerError("OpenBao AppRole credentials are delivered by systemd (LoadCredentialEncrypted=)")
        base = Path(directory)
        try:
            role = (base / f"openbao-{workload}.role-id").read_text().strip()
            secret = (base / f"openbao-{workload}.secret-id").read_text().strip()
        except OSError:
            raise BrokerError(f"no OpenBao AppRole credentials for workload {workload}") from None
        return role, secret

    def _call(self, method: str, path: str, token: str | None = None, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(f"{self.address}/v1/{path}", data=data, method=method)
        request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("X-Vault-Token", token)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return response.status, json.loads(response.read(1024 * 1024) or b"{}")
        except urllib.error.HTTPError as exc:
            exc.close()
            return exc.code, {}
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            raise BrokerError(f"OpenBao unavailable: {type(exc).__name__}") from None

    def _token(self, workload: str, fresh: bool = False) -> str:
        with self._lock:
            held = self._tokens.get(workload)
            if held and not fresh and held[1] > self.clock():
                return held[0]
            role, secret_id = self._credentials(workload)
            status, doc = self._call("POST", "auth/approle/login", body={"role_id": role, "secret_id": secret_id})
            auth = doc.get("auth") or {}
            if status != 200 or not auth.get("client_token"):
                self._tokens.pop(workload, None)
                raise BrokerError(f"OpenBao refused the AppRole login for workload {workload}")
            ttl = min(int(auth.get("lease_duration") or MAX_TTL), MAX_TTL)
            self._tokens[workload] = (auth["client_token"], self.clock() + max(ttl - 30, 1))
            return auth["client_token"]

    def _get(self, workload: str, path: str) -> tuple[int, dict]:
        status, doc = self._call("GET", path, token=self._token(workload))
        if status == 403:  # token expired or revoked early: log in once more
            status, doc = self._call("GET", path, token=self._token(workload, fresh=True))
        return status, doc

    def read(self, workload: str, name: str) -> tuple[bytes, int | None]:
        status, doc = self._get(workload, f"{self.mount}/data/{name}")
        if status == 404:
            raise BrokerError("not found")
        if status != 200:
            raise BrokerError(f"OpenBao refused the read ({status})")
        payload = (doc.get("data") or {}).get("data") or {}
        value = payload.get("value")
        if not isinstance(value, str):
            raise BrokerError("OpenBao record has no string 'value'")
        raw = base64.b64decode(value) if payload.get("encoding") == "base64" else value.encode()
        return raw, ((doc.get("data") or {}).get("metadata") or {}).get("version")

    def exists(self, workload: str, name: str) -> bool:
        status, doc = self._get(workload, f"{self.mount}/metadata/{name}")
        return status == 200


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


def make_backend(config: dict) -> Any:
    spec = config["backend"]
    if spec["type"] == "keyservice":
        return KeyServiceBackend(spec.get("vault"))
    return OpenBaoBackend(spec["address"], spec.get("mount", "arc"), spec.get("ca_file"))


# ─── Audit ─────────────────────────────────────────────────────────────────────────────────

class Audit:
    """Append-only JSON lines, each carrying an HMAC over the previous line's MAC and itself.

    The key comes from the systemd credential ``broker-audit-key`` when present, else from an
    owner-only key file next to the log. Without the key nobody can extend or rewrite the chain
    undetected; values are never written.
    """

    def __init__(self, path: Path, key: bytes | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.key = key or self._key()
        self._lock = threading.Lock()

    def _key(self) -> bytes:
        directory = os.environ.get("CREDENTIALS_DIRECTORY")
        if directory and (Path(directory) / "broker-audit-key").is_file():
            return (Path(directory) / "broker-audit-key").read_bytes().strip()
        key_file = self.path.with_name(self.path.name + ".key")
        if not key_file.exists():
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(secrets.token_hex(32).encode())
        info = os.lstat(key_file)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise BrokerError("audit key file must be owner-only")
        return key_file.read_bytes().strip()

    def _last_mac(self) -> str:
        if not self.path.exists():
            return GENESIS
        with self.path.open("rb") as handle:
            lines = handle.read().splitlines()
        return json.loads(lines[-1])["mac"] if lines else GENESIS

    def record(self, **entry: Any) -> None:
        with self._lock:
            body = {"time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                    "prev": self._last_mac(), **entry}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            body["mac"] = hmac.new(self.key, canonical, hashlib.sha256).hexdigest()
            line = json.dumps(body, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "ab") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())

    def verify(self) -> tuple[bool, int]:
        prev = GENESIS
        lines = self.path.read_bytes().splitlines() if self.path.exists() else []
        for number, line in enumerate(lines, 1):
            entry = json.loads(line)
            mac = entry.pop("mac", "")
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
            if entry.get("prev") != prev or not hmac.compare_digest(
                    mac, hmac.new(self.key, canonical, hashlib.sha256).hexdigest()):
                return False, number
            prev = mac
        return True, len(lines)


# ─── Broker ────────────────────────────────────────────────────────────────────────────────

def _field(value: Any) -> str | None:
    """A client-supplied string as it may appear in the audit log: short and printable."""
    if not isinstance(value, str):
        return None
    return "".join(c if c.isprintable() else "?" for c in value[:96])


class Broker:
    def __init__(self, config: dict, backend: Any, audit: Audit, clock: Callable[[], float] = time.monotonic,
                 account_of: Callable[[int], str | None] = _account):
        self.config = config
        self.backend = backend
        self.audit = audit
        self.clock = clock
        self.account_of = account_of
        self.rate = int(config.get("rate_per_minute", 120))
        self._calls: dict[int, collections.deque] = collections.defaultdict(collections.deque)
        self._rate_lock = threading.Lock()

    def _limited(self, uid: int) -> bool:
        now = self.clock()
        with self._rate_lock:
            calls = self._calls[uid]
            while calls and now - calls[0] > 60:
                calls.popleft()
            if len(calls) >= self.rate:
                return True
            calls.append(now)
            return False

    def handle(self, uid: int, pid: int | None, request: Any) -> dict:
        account = self.account_of(uid)
        base = {"uid": uid, "pid": pid, "account": account}
        if not isinstance(request, dict) or request.get("v") != 1 or set(request) - {"v", "op", "workload", "name"}:
            self.audit.record(**base, op=None, decision="bad-request")
            return {"ok": False, "error": "bad request"}
        op, workload, name = request.get("op"), request.get("workload"), request.get("name")
        base.update(op=_field(op), workload=_field(workload), name=_field(name))
        if self._limited(uid):
            self.audit.record(**base, decision="rate-limited")
            return {"ok": False, "error": "rate limited"}
        spec = self.config["workloads"].get(workload) if isinstance(workload, str) else None
        # One answer for every refusal: an unknown workload, an account that may not act as it
        # and a secret it was not granted all look the same, so refusals reveal nothing.
        if op not in {"get", "list"} or spec is None or account is None or account not in spec["accounts"]:
            self.audit.record(**base, decision="denied")
            return {"ok": False, "error": "denied"}
        if op == "list":
            try:
                names = [n for n in spec["secrets"] if self.backend.exists(workload, n)]
            except KeyServiceError as exc:
                self.audit.record(**base, decision="unavailable", detail=type(exc).__name__)
                return {"ok": False, "error": "unavailable"}
            self.audit.record(**base, decision="listed", count=len(names))
            return {"ok": True, "names": names}
        if not isinstance(name, str) or name not in spec["secrets"]:
            self.audit.record(**base, decision="denied")
            return {"ok": False, "error": "denied"}
        try:
            value, version = self.backend.read(workload, name)
        except KeyServiceError as exc:
            missing = "not found" in str(exc) or "revoked" in str(exc) or "no secret" in str(exc)
            self.audit.record(**base, decision="not-found" if missing else "unavailable")
            return {"ok": False, "error": "not found" if missing else "unavailable"}
        ttl = int(spec.get("ttl_seconds", MAX_TTL))
        self.audit.record(**base, decision="granted", version=version, ttl=ttl)
        return {"ok": True, "value": base64.b64encode(value).decode(), "version": version, "expires_in": ttl}


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        conn.settimeout(5)
        try:
            uid, pid = peer_credentials(conn)
        except (OSError, BrokerError):
            return
        data = b""
        try:
            while b"\n" not in data and len(data) <= MAX_REQUEST:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
        except OSError:
            return
        if len(data) > MAX_REQUEST:
            reply = self.server.broker.handle(uid, pid, None)  # type: ignore[attr-defined]
        else:
            try:
                request = json.loads(data.split(b"\n", 1)[0] or b"null")
            except (json.JSONDecodeError, UnicodeDecodeError):
                request = None
            reply = self.server.broker.handle(uid, pid, request)  # type: ignore[attr-defined]
        try:
            conn.sendall(json.dumps(reply).encode() + b"\n")
        except OSError:
            pass


_UnixServer = getattr(socketserver, "UnixStreamServer", object)


class BrokerServer(socketserver.ThreadingMixIn, _UnixServer):  # type: ignore[misc, valid-type]
    daemon_threads = True

    def __init__(self, path: Path, broker: Broker, mode: int = 0o660):
        if _UnixServer is object:
            raise BrokerError("the broker needs Unix domain sockets")
        path = Path(path)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            info = None
        if info is not None:
            if not stat.S_ISSOCK(info.st_mode):
                raise BrokerError(f"refusing to replace non-socket {path}")
            path.unlink()
        self.broker = broker
        old = os.umask(0o177)
        try:
            super().__init__(str(path), _Handler)
        finally:
            os.umask(old)
        # Group-accessible (0o660), never world. The socket's group permission is the broker's
        # first access boundary: only members of the deployment's client group can reach it (see
        # tests/test_broker_live.py::test_account_outside_the_client_group_cannot_reach_the_socket),
        # and the broker runs group-owned by that client group so its cross-account clients connect
        # while outsiders are refused at the filesystem layer. Per-workload authorization is then
        # enforced by uid/pid peer credentials (SO_PEERCRED/LOCAL_PEERCRED). World access is never
        # granted; a single-account deployment may pass mode=0o600.
        os.chmod(path, mode)  # codeql[py/overly-permissive-file-permissions]: 0o660 is the authorized client-group access boundary for this cross-account broker; world is never granted and uid peer-auth gates every request


# ─── Client ────────────────────────────────────────────────────────────────────────────────

def socket_path() -> Path:
    return Path(os.environ.get("ARC_BROKER_SOCKET") or DEFAULT_SOCKET)


def available(path: Path | None = None) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path or socket_path()).st_mode)
    except OSError:
        return False


def request(payload: dict, path: Path | None = None, timeout: float = 10.0) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        try:
            conn.connect(str(path or socket_path()))
            conn.sendall(json.dumps(payload).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 1024 * 1024:
                    raise BrokerError("broker reply too large")
        except OSError as exc:
            raise BrokerError(f"credential broker unavailable: {exc.strerror or type(exc).__name__}") from None
    try:
        return json.loads(data)
    except json.JSONDecodeError:
        raise BrokerError("credential broker sent an invalid reply") from None


class BrokerKeys:
    """The parts of KeyService that ARC components use, answered by the broker.

    Creating, rotating and revoking secrets are operator actions done as the broker account
    (``sudo -u arc-broker arc-keys ...``); a workload can only read what it was granted.
    """

    def __init__(self, workload: str, path: Path | None = None):
        if not WORKLOAD.match(workload):
            raise BrokerError("invalid workload name")
        self.workload = workload
        self.path = path

    def get(self, name: str, actor: str = "process", previous: bool = False) -> bytes:
        if previous:
            raise BrokerError("previous versions are not served by the broker")
        reply = request({"v": 1, "op": "get", "workload": self.workload, "name": name}, self.path)
        if not reply.get("ok"):
            raise BrokerError(f"credential broker refused {name!r} for workload {self.workload}: {reply.get('error')}")
        return base64.b64decode(reply["value"])

    def list(self) -> list[dict]:
        reply = request({"v": 1, "op": "list", "workload": self.workload}, self.path)
        if not reply.get("ok"):
            raise BrokerError(f"credential broker refused listing for workload {self.workload}: {reply.get('error')}")
        return [{"name": n} for n in reply["names"]]

    def get_or_create(self, name: str, purpose: str, size: int = 32, actor: str = "process") -> bytes:
        try:
            return self.get(name, actor)
        except BrokerError as exc:
            raise BrokerError(f"{exc}. Create it as the broker account: sudo -u arc-broker arc-keys put {name} "
                              f"--purpose '{purpose}' --generate {size}") from None

    def put(self, *args: Any, **kwargs: Any) -> int:
        raise BrokerError("the broker's secrets are managed as the broker account, not by workloads")


def host_keys(workload: str) -> Any:
    """The key source for an ARC component: the broker when this host runs one, else the
    account's own key service (desktops and single-user installs), else None."""
    if available():
        return BrokerKeys(workload)
    return KeyService() if KeyService.configured() else None


def brokered_environment(workload: str, secrets_map: dict[str, str]) -> dict[str, str]:
    """Values for a registry command's ``secrets`` ({ENV_NAME: secret-name}), fetched now."""
    if not secrets_map:
        return {}
    keys = host_keys(workload)
    if keys is None:
        raise BrokerError("this command needs credentials but the host has no broker or key service")
    out = {}
    for env_name, secret_name in secrets_map.items():
        value = keys.get(secret_name, actor=f"process:{workload}")
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            raise BrokerError(f"secret {secret_name!r} is not text and cannot go into an environment variable") from None
        if "\x00" in text:
            raise BrokerError(f"secret {secret_name!r} contains a NUL byte")
        out[env_name] = text
    return out


# ─── Command line ──────────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="arc-broker", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["serve", "check", "verify-audit"])
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = ap.parse_args(argv)
    try:
        config = load_config(args.config)
        audit_path = Path(config.get("audit", "/var/lib/arc-broker/audit.jsonl"))
        if args.command == "check":
            print(f"configuration ok: {len(config['workloads'])} workload(s), backend {config['backend']['type']}")
            return 0
        if args.command == "verify-audit":
            ok, count = Audit(audit_path).verify()
            print(f"audit chain {'intact' if ok else 'BROKEN at line ' + str(count)}: {count} entries")
            return 0 if ok else 1
        if os.getuid() == 0:
            raise BrokerError("the broker must run as its own unprivileged account, not root")
        broker = Broker(config, make_backend(config), Audit(audit_path))
        with BrokerServer(Path(config.get("socket", DEFAULT_SOCKET)), broker) as server:
            server.serve_forever()
    except KeyServiceError as exc:
        print(f"arc-broker: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
