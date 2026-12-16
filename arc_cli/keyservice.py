"""ARC Key Service: named, sealed, rotatable secrets that no file, variable or log ever holds in clear.

ARC never stores a secret value itself. Every value is sealed by a protector bound to this machine
or account, and only the sealed form is kept in an owner-only vault directory:

    systemd-creds   Linux: systemd credential encryption, TPM2-bound when the host has a TPM
    macos-keychain  macOS: the user's Keychain (value stays in the Keychain; vault keeps a reference)
    windows-dpapi   Windows: DPAPI, scoped to the user account
    secret-service  Linux desktop: the Secret Service (GNOME Keyring / KWallet) via secret-tool
    passphrase      fallback: scrypt + AES-256-GCM; needs the optional `cryptography` package
    aws-kms         optional, off by default: AWS KMS Encrypt/Decrypt; needs boto3 and a key id

Values reach the protector on stdin or in memory, never in argv or the environment. Every operation
appends to a hash-chained audit log that records names, versions, actors and results, never values.
The vault lives in $ARC_KEYS_DIR or ~/.config/arc/keys (mode 0700; files 0600; no symlinks).

    arc-keys init [--protector auto|NAME] [--aws-key-id ID]
    arc-keys status | list | audit [--verify]
    arc-keys put NAME [--purpose TEXT] (--generate BYTES | value on stdin)
    arc-keys get NAME (--to-fd N | --to-file PATH | stdout when it is not a terminal)
    arc-keys rotate NAME (--generate BYTES | value on stdin)
    arc-keys import NAME --from-file PATH [--remove-source]
    arc-keys revoke NAME
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .procenv import KEYSTORE_ENV, child_env

NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_VALUE = 64 * 1024
VAULT_FILE = "vault.json"
AUDIT_FILE = "audit.jsonl"
GENESIS = "0" * 64
CHECKPOINT = "arc-keys-checkpoint/v1"


class KeyServiceError(RuntimeError):
    """A key-service operation was refused or failed; the message never contains a value."""


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def default_dir() -> Path:
    configured = os.environ.get("ARC_KEYS_DIR")
    if configured:
        return Path(configured).expanduser()
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", Path.home())) / "arc" / "keys"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "arc" / "keys"


# ─── Protectors ──────────────────────────────────────────────────────────────────────────────

class Protector:
    """Seals one secret version. `ref` names it (arc.<name>.v<version>) and binds the sealed blob."""
    name = "abstract"
    protection = ""

    def __init__(self, vault_id: str, params: dict):
        self.vault_id, self.params = vault_id, params

    @classmethod
    def available(cls) -> tuple[bool, str]:
        return False, "not implemented"

    def seal(self, ref: str, value: bytes) -> bytes:
        raise NotImplementedError

    def unseal(self, ref: str, blob: bytes) -> bytes:
        raise NotImplementedError

    def destroy(self, ref: str, blob: bytes) -> None:
        """Remove anything held outside the vault (keystore items). Sealed blobs need nothing."""


def _run(argv: list[str], data: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(argv, input=data, capture_output=True, timeout=30, check=False,
                              env=child_env(KEYSTORE_ENV))
    except (OSError, subprocess.TimeoutExpired):
        raise KeyServiceError("credential protector could not complete the operation") from None
    if proc.returncode != 0:
        # Protector output is untrusted and may contain secret material.
        raise KeyServiceError(f"credential protector failed ({proc.returncode})")
    return proc.stdout


class SystemdCreds(Protector):
    name = "systemd-creds"

    @classmethod
    def available(cls) -> tuple[bool, str]:
        if not sys.platform.startswith("linux") or not shutil.which("systemd-creds"):
            return False, "needs Linux with systemd-creds"
        return True, "TPM2-bound" if cls._has_tpm2() else "host-key bound (no TPM2 found)"

    @staticmethod
    def _has_tpm2() -> bool:
        return subprocess.run(["systemd-creds", "has-tpm2", "--quiet"], capture_output=True,
                              timeout=10, check=False, env=child_env(KEYSTORE_ENV)).returncode == 0

    @property
    def protection(self) -> str:  # type: ignore[override]
        return self.available()[1]

    def _scope(self) -> list[str]:
        return [] if os.geteuid() == 0 else ["--user"]

    def seal(self, ref: str, value: bytes) -> bytes:
        return _run(["systemd-creds", *self._scope(), "encrypt", f"--name={ref}", "--with-key=auto", "-", "-"], value)

    def unseal(self, ref: str, blob: bytes) -> bytes:
        return _run(["systemd-creds", *self._scope(), "decrypt", f"--name={ref}", "-", "-"], blob)


class MacKeychain(Protector):
    name = "macos-keychain"
    protection = "macOS Keychain (user session)"

    @classmethod
    def available(cls) -> tuple[bool, str]:
        ok = sys.platform == "darwin" and shutil.which("security") is not None
        return ok, cls.protection if ok else "needs macOS"

    def _service(self) -> str:
        return f"arc.keys.{self.vault_id}"

    def _keychain(self) -> list[str]:
        path = self.params.get("keychain")
        return [path] if path else []

    def seal(self, ref: str, value: bytes) -> bytes:
        # `security -i` reads the command from stdin, so the value never appears in argv.
        encoded = base64.b64encode(value).decode()
        target = " ".join(f'"{p}"' for p in self._keychain())
        _run(["security", "-i"], f'add-generic-password -U -a "{ref}" -s "{self._service()}" -w "{encoded}" {target}\n'.encode())
        if self.unseal(ref, b"") != value:
            raise KeyServiceError("Keychain did not store the value")
        return b"keychain-item"

    def unseal(self, ref: str, blob: bytes) -> bytes:
        out = _run(["security", "find-generic-password", "-a", ref, "-s", self._service(), "-w", *self._keychain()])
        return base64.b64decode(out.strip())

    def destroy(self, ref: str, blob: bytes) -> None:
        subprocess.run(["security", "delete-generic-password", "-a", ref, "-s", self._service(), *self._keychain()],
                       capture_output=True, timeout=30, check=False, env=child_env(KEYSTORE_ENV))


class SecretService(Protector):
    name = "secret-service"
    protection = "Secret Service (desktop keyring)"

    @classmethod
    def available(cls) -> tuple[bool, str]:
        ok = sys.platform.startswith("linux") and shutil.which("secret-tool") is not None
        return ok, cls.protection if ok else "needs Linux with secret-tool"

    def _attrs(self, ref: str) -> list[str]:
        return ["service", f"arc.keys.{self.vault_id}", "account", ref]

    def seal(self, ref: str, value: bytes) -> bytes:
        _run(["secret-tool", "store", f"--label=ARC {ref}", *self._attrs(ref)], base64.b64encode(value))
        return b"secret-service-item"

    def unseal(self, ref: str, blob: bytes) -> bytes:
        return base64.b64decode(_run(["secret-tool", "lookup", *self._attrs(ref)]).strip())

    def destroy(self, ref: str, blob: bytes) -> None:
        subprocess.run(["secret-tool", "clear", *self._attrs(ref)], capture_output=True, timeout=30, check=False,
                       env=child_env(KEYSTORE_ENV))


class WindowsDPAPI(Protector):
    name = "windows-dpapi"
    protection = "Windows DPAPI (user account)"

    @classmethod
    def available(cls) -> tuple[bool, str]:
        return (True, cls.protection) if os.name == "nt" else (False, "needs Windows")

    @staticmethod
    def _call(fn_name: str, data: bytes, entropy: bytes) -> bytes:
        import ctypes
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        def blob(raw: bytes) -> tuple[Blob, object]:
            buf = ctypes.create_string_buffer(raw, len(raw))
            return Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

        crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32  # type: ignore[attr-defined]
        source, _keep1 = blob(data)
        extra, _keep2 = blob(entropy)
        out = Blob()
        fn = getattr(crypt32, fn_name)
        if not fn(ctypes.byref(source), None, ctypes.byref(extra), None, None, 0x1, ctypes.byref(out)):
            raise KeyServiceError(f"{fn_name} failed ({ctypes.GetLastError()})")  # type: ignore[attr-defined]
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)

    def seal(self, ref: str, value: bytes) -> bytes:
        return self._call("CryptProtectData", value, f"{self.vault_id}/{ref}".encode())

    def unseal(self, ref: str, blob: bytes) -> bytes:
        return self._call("CryptUnprotectData", blob, f"{self.vault_id}/{ref}".encode())


class Passphrase(Protector):
    name = "passphrase"
    protection = "passphrase (scrypt + AES-256-GCM)"
    _cache: dict[str, bytes] = {}

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            import cryptography.hazmat.primitives.ciphers.aead  # noqa: F401
        except ImportError:
            return False, "needs the optional 'cryptography' package"
        return True, cls.protection

    @staticmethod
    def _read_passphrase(prompt: str) -> bytes:
        fd = os.environ.get("ARC_KEYS_PASSPHRASE_FD")  # a descriptor number, never the passphrase
        # A systemd service gets it as an encrypted credential (LoadCredentialEncrypted=), which
        # systemd decrypts at start into a directory only that service can read.
        credential = Path(os.environ.get("CREDENTIALS_DIRECTORY", "")) / "arc-keys-passphrase"
        if fd:
            with os.fdopen(int(fd), "rb", closefd=False) as handle:
                value = handle.readline().rstrip(b"\r\n")
        elif os.environ.get("CREDENTIALS_DIRECTORY") and credential.is_file():
            info = os.stat(credential)
            if os.name == "posix" and info.st_mode & 0o007:
                raise KeyServiceError("the passphrase credential must not be readable by other accounts")
            value = credential.read_bytes().splitlines()[0] if credential.stat().st_size else b""
        elif sys.stdin.isatty():
            value = getpass.getpass(prompt).encode()
        else:
            raise KeyServiceError("passphrase needed: run on a terminal or set ARC_KEYS_PASSPHRASE_FD")
        if len(value) < 12:
            raise KeyServiceError("passphrase must be at least 12 characters")
        return value

    SCRYPT_N = 2 ** 17  # OWASP minimum for scrypt with r=8, p=1; vaults record the N they were made with

    @staticmethod
    def _derive(passphrase: bytes, salt: bytes, n: int) -> bytes:
        return hashlib.scrypt(passphrase, salt=salt, n=n, r=8, p=1, maxmem=256 * 1024 * 1024, dklen=32)

    @classmethod
    def initial_params(cls) -> dict:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        salt = secrets.token_bytes(16)
        first = cls._read_passphrase("New ARC key-service passphrase: ")
        if sys.stdin.isatty() and not os.environ.get("ARC_KEYS_PASSPHRASE_FD"):
            if not secrets.compare_digest(first, cls._read_passphrase("Repeat the passphrase: ")):
                raise KeyServiceError("passphrases did not match")
        key = cls._derive(first, salt, cls.SCRYPT_N)
        nonce = secrets.token_bytes(12)
        check = AESGCM(key).encrypt(nonce, b"arc-keys-verifier", b"verifier")
        return {"salt": base64.b64encode(salt).decode(), "verifier": base64.b64encode(nonce + check).decode(),
                "scrypt_n": cls.SCRYPT_N}

    def _key(self) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if self.vault_id in self._cache:
            return self._cache[self.vault_id]
        key = self._derive(self._read_passphrase("ARC key-service passphrase: "), base64.b64decode(self.params["salt"]),
                           int(self.params.get("scrypt_n", 2 ** 15)))
        raw = base64.b64decode(self.params["verifier"])
        try:
            AESGCM(key).decrypt(raw[:12], raw[12:], b"verifier")
        except Exception:
            raise KeyServiceError("wrong passphrase") from None
        self._cache[self.vault_id] = key
        return key

    def seal(self, ref: str, value: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._key()).encrypt(nonce, value, f"{self.vault_id}/{ref}".encode())

    def unseal(self, ref: str, blob: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        try:
            return AESGCM(self._key()).decrypt(blob[:12], blob[12:], f"{self.vault_id}/{ref}".encode())
        except Exception:
            raise KeyServiceError("sealed value failed authentication") from None


class AwsKms(Protector):
    name = "aws-kms"
    protection = "AWS KMS (optional; billed by AWS per key and request)"

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            import boto3  # noqa: F401
        except ImportError:
            return False, "needs boto3 and an explicit --aws-key-id"
        return True, cls.protection

    def _client(self):
        import boto3
        return boto3.client("kms", region_name=self.params.get("region"))

    def _context(self, ref: str) -> dict:
        return {"arc-vault": self.vault_id, "arc-secret": ref}

    def seal(self, ref: str, value: bytes) -> bytes:
        out = self._client().encrypt(KeyId=self.params["key_id"], Plaintext=value, EncryptionContext=self._context(ref))
        return out["CiphertextBlob"]

    def unseal(self, ref: str, blob: bytes) -> bytes:
        out = self._client().decrypt(KeyId=self.params["key_id"], CiphertextBlob=blob, EncryptionContext=self._context(ref))
        return out["Plaintext"]


PROTECTORS: dict[str, type[Protector]] = {p.name: p for p in (SystemdCreds, MacKeychain, WindowsDPAPI, SecretService, Passphrase, AwsKms)}
# AWS KMS is never chosen automatically.
AUTO_ORDER = ["systemd-creds", "macos-keychain", "windows-dpapi", "secret-service", "passphrase"]


def choose_protector() -> str:
    reasons = []
    for name in AUTO_ORDER:
        ok, why = PROTECTORS[name].available()
        if ok:
            return name
        reasons.append(f"{name}: {why}")
    raise KeyServiceError("no protector available on this machine (" + "; ".join(reasons) + ")")


# ─── Private files ──────────────────────────────────────────────────────────────────────────

def _check_private_dir(path: Path) -> None:
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise KeyServiceError(f"key vault is not a directory: {path}")
    if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
        raise KeyServiceError(f"key vault must be owned by this account and mode 0700: {path}")


def _tighten_dir(path: Path) -> None:
    """Sets 0700 on a directory this account owns, refusing a symlink or another owner's folder.
    The mode is changed through a descriptor opened without following links."""
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise KeyServiceError(f"key vault is not a directory: {path}")
    if os.name != "posix":
        return
    if info.st_uid != os.getuid():
        raise KeyServiceError(f"key vault must be owned by this account: {path}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    _check_private_dir(path)


def _read_private(path: Path, limit: int | None = 4 * MAX_VALUE) -> bytes:
    if path.is_symlink():
        raise OSError("symbolic links are not allowed for key-service files")
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise KeyServiceError(f"not a regular file: {path.name}")
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
            raise KeyServiceError(f"must be an owner-only file: {path.name}")
        if limit is None:
            return handle.read()
        value = handle.read(limit + 1)
        if len(value) > limit:
            raise KeyServiceError("key-service file exceeds the read limit")
        return value


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


# ─── Key service ────────────────────────────────────────────────────────────────────────────

class KeyService:
    def __init__(self, root: Path | None = None, protector: Protector | None = None):
        self.root = Path(root) if root else default_dir()
        _check_private_dir(self.root)
        _check_private_dir(self.root / "secrets")
        self.config = json.loads(_read_private(self.root / VAULT_FILE))
        self.vault_id = self.config["vault_id"]
        self.protector = protector or PROTECTORS[self.config["protector"]](self.vault_id, self.config.get("params", {}))

    # Construction ------------------------------------------------------------------------

    @staticmethod
    def configured(root: Path | None = None) -> bool:
        return ((Path(root) if root else default_dir()) / VAULT_FILE).exists()

    @classmethod
    def init(cls, root: Path | None = None, protector: str = "auto", params: dict | None = None,
             actor: str = "operator", _protector: Protector | None = None) -> "KeyService":
        root = Path(root) if root else default_dir()
        if root.exists() or root.is_symlink():
            _check_private_dir(root)
        if (root / VAULT_FILE).exists() or (root / VAULT_FILE).is_symlink():
            raise KeyServiceError(f"vault already initialized: {root}")
        if (root / "secrets").exists() or (root / "secrets").is_symlink():
            _check_private_dir(root / "secrets")
        name = _protector.name if _protector else (choose_protector() if protector == "auto" else protector)
        if name not in PROTECTORS and not _protector:
            raise KeyServiceError(f"unknown protector: {name}")
        if not _protector:
            ok, why = PROTECTORS[name].available()
            if not ok:
                raise KeyServiceError(f"protector {name} unavailable: {why}")
        params = dict(params or {})
        if name == "aws-kms" and not params.get("key_id"):
            raise KeyServiceError("aws-kms needs an explicit key id")
        if name == "passphrase" and not _protector:
            params.update(Passphrase.initial_params())
        root.parent.mkdir(parents=True, exist_ok=True)
        root.mkdir(mode=0o700, exist_ok=True)
        _tighten_dir(root)
        (root / "secrets").mkdir(mode=0o700, exist_ok=True)
        _check_private_dir(root / "secrets")
        config = {"format": 1, "vault_id": uuid.uuid4().hex[:16], "protector": name, "params": params, "created": _now()}
        _write_private(root / VAULT_FILE, json.dumps(config, indent=2).encode())
        service = cls(root, _protector)
        service._audit(actor, "init", None, None, "ok", protector=name)
        return service

    # Audit -------------------------------------------------------------------------------

    @contextmanager
    def _locked(self) -> Iterator[None]:
        _check_private_dir(self.root)
        _check_private_dir(self.root / "secrets")
        lock = self.root / ".lock"
        if lock.is_symlink():
            raise KeyServiceError("symbolic links are not allowed for the vault lock")
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0), 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and
                    (info.st_mode & 0o077 or info.st_uid != os.getuid())):
                raise KeyServiceError("vault lock must be an owner-only regular file")
            if os.name == "posix":
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
            elif os.name == "nt":
                # Windows has no flock. Serialize the audit-chain critical section with a
                # mandatory byte-range lock on the lock file (CRT _locking): separate handles
                # in this process and in other processes contend for the same range, so
                # concurrent readers can no longer read the same chain head and fork the
                # hash chain. os.close(fd) in the finally releases it.
                import msvcrt
                os.lseek(fd, 0, 0)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            yield
        finally:
            os.close(fd)

    def _audit(self, actor: str, action: str, name: str | None, version: int | None, result: str, **extra) -> None:
        path = self.root / AUDIT_FILE
        prev = GENESIS
        if path.exists():
            lines = _read_private(path, None).splitlines()
            if lines:
                prev = hashlib.sha256(lines[-1]).hexdigest()
        entry = {"time": _now(), "actor": actor, "action": action, "name": name, "version": version,
                 "result": result, "prev": prev, **extra}
        line = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def audit_entries(self) -> list[dict]:
        path = self.root / AUDIT_FILE
        return [json.loads(line) for line in _read_private(path, None).splitlines()] if path.exists() else []

    def checkpoint(self) -> str:
        """A short statement of the audit chain's current head. Keep copies somewhere this account
        cannot write (another machine, a signed commit, a printout): a later ``verify_audit``
        against one shows the history up to that point was not rewritten."""
        path = self.root / AUDIT_FILE
        lines = _read_private(path, None).splitlines() if path.exists() else []
        head = hashlib.sha256(lines[-1]).hexdigest() if lines else GENESIS
        return f"{CHECKPOINT}:{self.config['vault_id']}:{len(lines)}:{head}"

    def verify_audit(self, anchor: str | None = None) -> tuple[bool, int]:
        """(intact, count). With ``anchor`` (a checkpoint), the chain must also still contain the
        anchored entry unchanged; a rewritten or truncated history fails at that entry."""
        want = None
        if anchor is not None:
            parts = anchor.strip().split(":")
            if (len(parts) != 4 or parts[0] != CHECKPOINT or parts[1] != self.config["vault_id"]
                    or not parts[2].isdecimal() or not re.fullmatch(r"[0-9a-f]{64}", parts[3])):
                raise KeyServiceError("not a checkpoint for this vault")
            want = (int(parts[2]), parts[3])
        prev = GENESIS
        path = self.root / AUDIT_FILE
        lines = _read_private(path, None).splitlines() if path.exists() else []
        for number, line in enumerate(lines, 1):
            if json.loads(line).get("prev") != prev:
                return False, number
            prev = hashlib.sha256(line).hexdigest()
            if want and number == want[0] and prev != want[1]:
                return False, number
        if want and want[0] > len(lines):
            return False, len(lines)
        if want and want[0] == 0 and want[1] != GENESIS:
            return False, 0
        return True, len(lines)

    # Records -----------------------------------------------------------------------------

    @staticmethod
    def _check_name(name: str) -> None:
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise KeyServiceError("secret names are 1-64 characters: a-z 0-9 . _ - (starting with a letter or digit)")

    def _record_path(self, name: str) -> Path:
        self._check_name(name)
        _check_private_dir(self.root)
        _check_private_dir(self.root / "secrets")
        return self.root / "secrets" / f"{name}.json"

    def _record(self, name: str) -> dict | None:
        path = self._record_path(name)
        return json.loads(_read_private(path)) if path.exists() or path.is_symlink() else None

    @staticmethod
    def _ref(name: str, version: int) -> str:
        return f"arc.{name}.v{version}"

    def list(self) -> list[dict]:
        _check_private_dir(self.root)
        _check_private_dir(self.root / "secrets")
        out = []
        for path in sorted((self.root / "secrets").glob("*.json")):
            record = json.loads(_read_private(path))
            out.append({k: record.get(k) for k in ("name", "version", "purpose", "created", "rotated", "revoked", "protector")})
        return out

    # Operations --------------------------------------------------------------------------

    def _seal_version(self, name: str, version: int, value: bytes) -> str:
        if not isinstance(value, bytes) or not value or len(value) > MAX_VALUE:
            raise KeyServiceError(f"value must be 1..{MAX_VALUE} bytes")
        return base64.b64encode(self.protector.seal(self._ref(name, version), value)).decode()

    def put(self, name: str, value: bytes, purpose: str = "", actor: str = "operator") -> int:
        with self._locked():
            record = self._record(name)
            if record and not record.get("revoked"):
                self._audit(actor, "put", name, record["version"], "refused-exists")
                raise KeyServiceError(f"secret {name} exists; use rotate")
            version = (record or {}).get("version", 0) + 1
            blob = self._seal_version(name, version, value)
            stamp = _now()
            _write_private(self._record_path(name), json.dumps({
                "name": name, "version": version, "purpose": purpose[:200], "created": stamp, "rotated": None,
                "revoked": None, "protector": self.protector.name, "blob": blob, "previous": None,
            }, indent=2).encode())
            self._audit(actor, "put", name, version, "ok")
            return version

    def get(self, name: str, actor: str = "operator", previous: bool = False) -> bytes:
        with self._locked():  # the audit append must not race another writer's chain link
            return self._get(name, actor, previous)

    def _get(self, name: str, actor: str, previous: bool) -> bytes:
        record = self._record(name)
        if not record or record.get("revoked"):
            self._audit(actor, "get", name, None, "refused-missing")
            raise KeyServiceError(f"no secret named {name}")
        version, blob = record["version"], record["blob"]
        if previous:
            if not record.get("previous"):
                raise KeyServiceError(f"{name} has no previous version")
            version, blob = record["previous"]["version"], record["previous"]["blob"]
        try:
            value = self.protector.unseal(self._ref(name, version), base64.b64decode(blob))
        except Exception as exc:
            self._audit(actor, "get", name, version, "error")
            raise KeyServiceError(f"could not unseal {name} v{version}: {type(exc).__name__}") from None
        self._audit(actor, "get", name, version, "ok")
        return value

    def rotate(self, name: str, value: bytes, actor: str = "operator") -> int:
        """New version becomes current; exactly one previous version is kept for in-flight readers."""
        with self._locked():
            record = self._record(name)
            if not record or record.get("revoked"):
                raise KeyServiceError(f"no secret named {name}")
            old = record.get("previous")
            version = record["version"] + 1
            blob = self._seal_version(name, version, value)  # seal first: a failure leaves both versions intact
            if old:
                self.protector.destroy(self._ref(name, old["version"]), base64.b64decode(old["blob"]))
            record["previous"] = {"version": record["version"], "blob": record["blob"], "retired": _now()}
            record.update(version=version, blob=blob, rotated=_now(), protector=self.protector.name)
            _write_private(self._record_path(name), json.dumps(record, indent=2).encode())
            self._audit(actor, "rotate", name, version, "ok")
            return version

    def revoke(self, name: str, actor: str = "operator") -> None:
        with self._locked():
            record = self._record(name)
            if not record or record.get("revoked"):
                raise KeyServiceError(f"no secret named {name}")
            for item in (record, record.get("previous")):
                if item:
                    self.protector.destroy(self._ref(name, item["version"]), base64.b64decode(item["blob"]))
            record.update(blob=None, previous=None, revoked=_now())
            _write_private(self._record_path(name), json.dumps(record, indent=2).encode())
            self._audit(actor, "revoke", name, record["version"], "ok")

    def get_or_create(self, name: str, purpose: str, size: int = 32, actor: str = "process") -> bytes:
        try:
            return self.get(name, actor=actor)
        except KeyServiceError:
            if self._record(name):
                # Present but unreadable, or revoked: never mint a replacement silently. A revoked
                # key is replaced only by an explicit put from the operator.
                raise
        self.put(name, secrets.token_bytes(size), purpose=purpose, actor=actor)
        return self.get(name, actor=actor)

    def status(self) -> dict:
        ok, why = PROTECTORS[self.protector.name].available() if self.protector.name in PROTECTORS else (True, "injected")
        intact, entries = self.verify_audit()
        return {"vault": str(self.root), "vault_id": self.vault_id, "protector": self.protector.name,
                "protection": why if ok else f"UNAVAILABLE: {why}", "secrets": len(self.list()),
                "audit_entries": entries, "audit_intact": intact}


# ─── CLI ────────────────────────────────────────────────────────────────────────────────────

def _actor() -> str:
    return f"human:{getpass.getuser()}@{platform.node().split('.')[0] or 'host'}"


def _value_from_stdin(args) -> bytes:
    if getattr(args, "generate", None):
        # Printable (base64url) so the value can be used as a bearer token or typed into a client.
        return secrets.token_urlsafe(args.generate).encode()
    if sys.stdin.isatty():
        value = getpass.getpass("Value (input hidden): ").encode()
    else:
        value = sys.stdin.buffer.read(MAX_VALUE + 1)
        if value.endswith(b"\n"):
            value = value[:-1]
    if not value:
        raise KeyServiceError("empty value")
    return value


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="arc-keys", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vault", type=Path, help="vault directory (default: $ARC_KEYS_DIR or ~/.config/arc/keys)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--protector", default="auto", choices=["auto", *PROTECTORS])
    p.add_argument("--aws-key-id"); p.add_argument("--aws-region")
    sub.add_parser("status"); sub.add_parser("list")
    p = sub.add_parser("audit"); p.add_argument("--verify", action="store_true")
    p.add_argument("--anchor", help="a checkpoint kept elsewhere; --verify then also proves history up to it is unchanged")
    p.add_argument("--checkpoint", action="store_true", help="print the current checkpoint to keep off this machine")
    for verb in ("put", "rotate"):
        p = sub.add_parser(verb); p.add_argument("name")
        p.add_argument("--generate", type=int, metavar="BYTES", help="generate this many random bytes, stored as printable base64url text")
        if verb == "put":
            p.add_argument("--purpose", default="")
    p = sub.add_parser("get"); p.add_argument("name"); p.add_argument("--previous", action="store_true")
    g = p.add_mutually_exclusive_group(); g.add_argument("--to-fd", type=int); g.add_argument("--to-file", type=Path)
    p = sub.add_parser("import"); p.add_argument("name"); p.add_argument("--from-file", type=Path, required=True)
    p.add_argument("--purpose", default=""); p.add_argument("--remove-source", action="store_true")
    p = sub.add_parser("revoke"); p.add_argument("name")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "init":
            params = {k: v for k, v in {"key_id": args.aws_key_id, "region": args.aws_region}.items() if v}
            service = KeyService.init(args.vault, args.protector, params, actor=_actor())
            print(json.dumps(service.status(), indent=2))
            return 0
        service = KeyService(args.vault)
        if args.cmd == "status":
            print(json.dumps(service.status(), indent=2))
        elif args.cmd == "list":
            print(json.dumps(service.list(), indent=2))
        elif args.cmd == "audit":
            if args.checkpoint:
                print(service.checkpoint())
                return 0
            if args.verify:
                intact, count = service.verify_audit(args.anchor)
                print(f"audit chain {'intact' if intact else 'BROKEN at entry ' + str(count)} ({count} entries)")
                return 0 if intact else 1
            for entry in service.audit_entries():
                print(json.dumps(entry, sort_keys=True))
        elif args.cmd == "put":
            print(f"{args.name} v{service.put(args.name, _value_from_stdin(args), args.purpose, _actor())}")
        elif args.cmd == "rotate":
            print(f"{args.name} v{service.rotate(args.name, _value_from_stdin(args), _actor())}")
        elif args.cmd == "import":
            value = _read_private(args.from_file)
            if args.from_file.suffix != ".signing-key" and value.endswith(b"\n"):
                try:  # a text token saved by an editor: drop its one trailing line ending
                    value.decode("utf-8")
                    value = value[:-2] if value.endswith(b"\r\n") else value[:-1]
                except UnicodeDecodeError:
                    pass  # binary key material is imported byte for byte
            version = service.put(args.name, value, args.purpose or f"imported from {args.from_file.name}", _actor())
            if args.remove_source:
                if service.get(args.name, actor=_actor()) != value:
                    raise KeyServiceError("imported value did not read back; source kept")
                args.from_file.unlink()
            print(f"{args.name} v{version}" + (" (source removed)" if args.remove_source else ""))
        elif args.cmd == "revoke":
            service.revoke(args.name, _actor())
            print(f"{args.name} revoked")
        elif args.cmd == "get":
            value = service.get(args.name, actor=_actor(), previous=args.previous)
            if args.to_fd is not None:
                view = memoryview(value)
                while view:
                    view = view[os.write(args.to_fd, view):]
            elif args.to_file:
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                with os.fdopen(os.open(args.to_file, flags, 0o600), "wb") as handle:
                    handle.write(value)
            elif sys.stdout.isatty():
                raise KeyServiceError("refusing to print a secret to a terminal; use --to-fd, --to-file or a pipe")
            else:
                sys.stdout.buffer.write(value)
        return 0
    except (KeyServiceError, OSError, ValueError) as exc:
        print(f"arc-keys: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
