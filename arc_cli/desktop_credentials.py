"""ARC Desktop's runtime credentials, held in Desktop's own key-service vault.

Desktop keeps one vault of its own (``<state>/keys``), separate from any runtime's vault, sealed by
the platform protector the key service chooses: the macOS Keychain, Windows DPAPI or the Secret
Service. A token never touches disk in plain text, and Desktop never asks a runtime for a vault.

Credentials are stored per runtime origin and per role:

- ``session``: reads objectives and submits or cancels them.
- ``decide``: decides approvals. Kept apart so the credential that asks for work never approves it.

Only ``arc1.`` client tokens are accepted, so the vault never holds anything else by mistake.
Tokens are issued, rotated and revoked by the runtime (``aip_server client ...``); removing one
here only forgets it on this machine.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Callable

from .aip_client import check_origin
from .aip_tokens import TOKEN
from .keyservice import KeyService, KeyServiceError, Protector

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
        if not TOKEN.match(token):
            raise CredentialError("that is not an ARC client token (arc1.tk-...)")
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
