"""ARC Desktop's runtime credentials, held in Desktop's own key-service vault.

Desktop keeps one vault of its own (``<state>/keys``), separate from any runtime's vault, sealed by
the platform protector the key service chooses: the macOS Keychain, Windows DPAPI or the Secret
Service. A token never touches disk in plain text, and Desktop never asks a runtime for a vault.

Credentials are stored per runtime origin and per role:

- ``session``: reads objectives and submits or cancels them.
- ``decide``: decides approvals. Kept apart so the credential that asks for work never approves it.

A credential is whatever bearer token the runtime's own credential system issues: an ``arc1.``
client token from the fixture runtime's registry, or a token from the live server's credential
ledger. Desktop has no credential system of its own. Only bearer-token characters (RFC 6750) are
accepted, so a pasted sentence, a key file or a password-like string is refused. Tokens are
issued, rotated and revoked by the runtime; removing one here only forgets it on this machine.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Callable

from .aip_client import check_origin
from .keyservice import KeyService, KeyServiceError, Protector

BEARER = re.compile(r"^[A-Za-z0-9._~+/=-]{32,512}$")
ROLES = ("session", "decide")
ACTOR = "arc-desktop"


class CredentialError(ValueError):
    pass


def _name(origin: str, role: str) -> str:
    if role not in ROLES:
        raise CredentialError(f"the role is one of {', '.join(ROLES)}")
    return f"aip.{hashlib.sha256(check_origin(origin).encode()).hexdigest()[:16]}.{role}"


class DesktopCredentials:
    def __init__(self, state_dir: Path, protector: Protector | None = None):
        root = Path(state_dir) / "keys"
        if not KeyService.configured(root):
            KeyService.init(root, actor=ACTOR, _protector=protector)
        self.vault = KeyService(root, protector)

    def save(self, origin: str, role: str, token: str) -> None:
        token = token.strip()
        if not BEARER.match(token):
            raise CredentialError("that is not a bearer token: 32-512 letters, digits and . _ ~ + / = -")
        name = _name(origin, role)
        purpose = f"ARC Desktop {role} credential for {check_origin(origin)}"
        try:
            self.vault.put(name, token.encode(), purpose=purpose, actor=ACTOR)
        except KeyServiceError:
            self.vault.rotate(name, token.encode(), actor=ACTOR)

    def has(self, origin: str, role: str) -> bool:
        name = _name(origin, role)
        return any(r["name"] == name and not r["revoked"] for r in self.vault.list())

    def source(self, origin: str, role: str) -> Callable[[], str]:
        """A callable that unseals the token at the moment of each request."""
        name = _name(origin, role)

        def token() -> str:
            try:
                return self.vault.get(name, actor=ACTOR).decode()
            except KeyServiceError:
                raise CredentialError(f"no {role} credential is stored for this runtime") from None
        return token

    def forget(self, origin: str, role: str) -> None:
        try:
            self.vault.revoke(_name(origin, role), actor=ACTOR)
        except KeyServiceError:
            pass
