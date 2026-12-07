"""Environment for child processes: deny by default.

ARC never hands its whole environment to a program it starts. A child gets a
small base set (locale, PATH, HOME, temp directories and the Windows
equivalents), ARC's own non-secret configuration pointers when the child is an
ARC component, the names its call site declares, and values injected by the
caller. Names that look like credentials are only forwarded when a call site
names them exactly; a prefix or a registry entry can never pull one in.
"""
from __future__ import annotations

import os
import re
from typing import Iterable, Mapping

BASE = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "TERM", "TMPDIR",
    "NO_COLOR",
    # Windows needs these for almost any program to start.
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERNAME",
    "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "PROGRAMW6432", "COMMONPROGRAMFILES", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
})
BASE_PREFIXES = ("LC_",)

# ARC's own configuration pointers (paths and labels) that ARC components read.
ARC_PREFIXES = ("ARC_", "XDG_")
ARC_NAMES = frozenset({"OPS_ROOT", "JUNIOR_ROOT", "JR_LEGACY"})

# Never forwarded, even when declared: identity and approval switches that only
# the sovereign operator's own shell may set.
CONTROL = frozenset({
    "ARC_SESSION_TOKEN", "ARC_TRUST_ENV_IDENTITY", "ARC_ALLOW_SELF_APPROVAL",
    "ARC_ACTOR", "ARC_ROLE", "ARC_SEAT", "ARC_KEYS_PASSPHRASE_FD",
})

SECRET = re.compile(
    r"TOKEN|SECRET|PASSW|PASSPHRASE|CREDENTIAL|PRIVATE|COOKIE|AUTH|WEBHOOK|"
    r"API_?KEY|ACCESS_?KEY|SIGNING_?KEY|(^|_)KEY($|_)|(^|_)PAT($|_)|"
    r"DSN$|DATABASE_URL|CONNECTION_STRING|_URI$",
    re.IGNORECASE,
)
# Selectors for the local Docker engine (never registry logins: those live in DOCKER_CONFIG).
DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY")
# AWS CLI selectors. Credentials come from the AWS config (credential_process or
# SSO cache), never from ARC's environment.
AWS_ENV = ("AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_CONFIG_FILE",
           "AWS_SHARED_CREDENTIALS_FILE", "AWS_CA_BUNDLE", "AWS_EC2_METADATA_DISABLED", "TPM2TOOLS_*")
# Desktop session plumbing the OS keystore CLIs (secret-tool, security) need.
KEYSTORE_ENV = ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\(X86\))?$")


def looks_secret(name: str) -> bool:
    return bool(SECRET.search(name))


def _declared(allow: Iterable[str]) -> tuple[frozenset[str], tuple[str, ...]]:
    exact, prefixes = set(), []
    for item in allow:
        if item.endswith("*"):
            prefixes.append(item[:-1].upper())
        else:
            exact.add(item.upper())
    return frozenset(exact), tuple(prefixes)


def child_env(allow: Iterable[str] = (), *, arc_config: bool = False,
              inject: Mapping[str, str] | None = None,
              source: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the environment for a child process.

    ``allow`` lists extra names; an entry ending in ``*`` is a prefix and never
    matches a credential-looking name. ``arc_config`` forwards ARC's non-secret
    configuration pointers. ``inject`` sets values the caller holds (for example
    one scoped credential from the key service) and always wins.
    """
    env = os.environ if source is None else source
    exact, prefixes = _declared(allow)
    out: dict[str, str] = {}
    for name, value in env.items():
        key = name.upper()
        if key in CONTROL:
            continue
        if key in exact:
            out[name] = value
            continue
        if looks_secret(key):
            continue
        if (key in BASE or key.startswith(BASE_PREFIXES) or key.startswith(prefixes)
                or (arc_config and (key in ARC_NAMES or key.startswith(ARC_PREFIXES)))):
            out[name] = value
    for name, value in (inject or {}).items():
        if not NAME.match(name) or name.upper() in CONTROL:
            raise ValueError(f"refusing to inject environment name {name!r}")
        out[name] = value
    return out


def registry_secret_errors(command_id: str, secrets_map: object, workload: object) -> list[str]:
    """Validate ``secrets`` ({ENV_NAME: secret-name}) and ``workload`` on a registry entry."""
    out = []
    if workload is not None and (not isinstance(workload, str) or not re.match(r"^[a-z][a-z0-9-]{0,47}$", workload)):
        out.append(f"{command_id}: invalid workload")
    if secrets_map is None:
        return out
    if not isinstance(secrets_map, dict):
        return out + [f"{command_id}: secrets must map variable names to secret names"]
    for env_name, secret_name in secrets_map.items():
        if not NAME.match(env_name) or env_name.endswith(")") or env_name.upper() in CONTROL:
            out.append(f"{command_id}: invalid secrets variable {env_name!r}")
        if not isinstance(secret_name, str) or not re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", secret_name):
            out.append(f"{command_id}: invalid secret name for {env_name}")
    return out


def registry_env_errors(command_id: str, names: object) -> list[str]:
    """Validate a registry entry's ``env`` list: plain non-secret names only."""
    if names is None:
        return []
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return [f"{command_id}: env must be a list of variable names"]
    out = []
    for name in names:
        bare = name[:-1] if name.endswith("*") else name
        if not NAME.match(bare):
            out.append(f"{command_id}: invalid env name {name!r}")
        elif name.upper() in CONTROL:
            out.append(f"{command_id}: env may not forward identity control {name}")
        elif looks_secret(bare):
            out.append(f"{command_id}: env may not forward credential-like {name}; "
                       "credentials come from the key service, not the environment")
    return out
