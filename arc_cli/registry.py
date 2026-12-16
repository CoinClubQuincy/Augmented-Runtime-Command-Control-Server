from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any

from .procenv import registry_env_errors, registry_secret_errors

EFFECTS = {"observe", "record", "mutate", "consequential", "destructive"}
REQUIRED = {"id", "path", "summary", "domain", "provider", "effect", "s_level", "maturity", "surfaces"}


@dataclass(frozen=True)
class Command:
    raw: dict[str, Any]

    def __getattr__(self, name: str) -> Any:
        try:
            return self.raw[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    @property
    def words(self) -> tuple[str, ...]:
        return tuple(self.path.split())


class Registry:
    def __init__(self, data: dict[str, Any]):
        self.schema = data.get("schema")
        self.fingerprint = "sha256:" + hashlib.sha256(
            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        self.roles = data.get("seats", {})
        self.seats = data.get("roles", {})
        self.models = data.get("models", {})
        self.dependencies = data.get("dependencies", [])
        self.frameworks = data.get("frameworks", [])
        self.subsystems = data.get("subsystems", [])
        self.roots = data.get("roots", [])
        self.repositories = data.get("repositories", [])
        self.endpoints = data.get("endpoints", [])
        self.managed_executables = data.get("managed_executables", [])
        self.executable_classifications = data.get("executable_classifications", {})
        self.surface_classes = data.get("surface_classes", [])
        self.commands = [Command(x) for x in data.get("commands", [])]
        self.by_id = {c.id: c for c in self.commands}

    @classmethod
    def load(cls, path: str | None = None) -> "Registry":
        target = Path(path) if path else files("arc_cli").joinpath("registry.json")
        return cls(json.loads(target.read_text(encoding="utf-8")))

    def errors(self) -> list[str]:
        out: list[str] = []
        if self.schema not in {"arc.registry/v1", "arc.registry/v2", "arc.registry/v3"}:
            out.append(f"unsupported registry schema: {self.schema}")
        for role, policy in self.roles.items():
            if policy.get("max_effect") not in EFFECTS:
                out.append(f"role {role}: invalid max_effect {policy.get('max_effect')}")
        for model, profile in self.models.items():
            if profile.get("max_effect") not in EFFECTS:
                out.append(f"model {model}: invalid max_effect {profile.get('max_effect')}")
        dependency_names = [item.get("id") for item in self.dependencies]
        if len(dependency_names) != len(set(dependency_names)):
            out.append("duplicate dependency id")
        subsystem_ids = [item.get("id") for item in self.subsystems]
        if len(subsystem_ids) != len(set(subsystem_ids)):
            out.append("duplicate subsystem id")
        for kind, rows in (("root", self.roots), ("repository", self.repositories),
                           ("endpoint", self.endpoints), ("surface", self.surface_classes)):
            ids = [item.get("id") for item in rows]
            if len(ids) != len(set(ids)):
                out.append(f"duplicate {kind} id")
        seen_paths: set[str] = set()
        seen_ids: set[str] = set()
        for i, c in enumerate(self.commands):
            missing = REQUIRED - c.raw.keys()
            if missing:
                out.append(f"command[{i}] missing: {', '.join(sorted(missing))}")
                continue
            if c.id in seen_ids:
                out.append(f"duplicate id: {c.id}")
            if c.path in seen_paths:
                out.append(f"duplicate path: {c.path}")
            seen_ids.add(c.id); seen_paths.add(c.path)
            if c.effect not in EFFECTS:
                out.append(f"{c.id}: invalid effect {c.effect}")
            if c.effect != "observe" and not c.raw.get("evidence"):
                out.append(f"{c.id}: mutating action lacks evidence contract")
            if c.effect in {"consequential", "destructive"} and not c.raw.get("approval"):
                out.append(f"{c.id}: consequential action lacks approval policy")
            for role in c.raw.get("seats", []):
                if role not in self.roles:
                    out.append(f"{c.id}: unknown role {role}")
            if c.raw.get("role") and c.raw["role"] not in self.seats:
                out.append(f"{c.id}: unknown seat {c.raw['seat']}")
            if c.provider == "process" and not c.raw.get("argv"):
                out.append(f"{c.id}: process provider lacks argv")
            out.extend(registry_env_errors(c.id, c.raw.get("env")))
            out.extend(registry_secret_errors(c.id, c.raw.get("secrets"), c.raw.get("workload")))
            policy = c.raw.get("arg_policy", {})
            for pattern in policy.get("patterns", []):
                if pattern:
                    try: re.compile(pattern)
                    except re.error as exc: out.append(f"{c.id}: invalid argument pattern: {exc}")
        for surface in self.surface_classes:
            if not surface.get("routes"):
                out.append(f"surface {surface.get('id')}: no routes")
            for route in surface.get("routes", []):
                if route not in self.by_id:
                    out.append(f"surface {surface.get('id')}: unknown route {route}")
        for key, item in self.executable_classifications.items():
            route = item.get("route")
            if route and route not in self.by_id:
                out.append(f"executable {key}: unknown route {route}")
        return out

    def model_profile(self, model: str) -> dict[str, Any]:
        exact = self.models.get(model)
        if exact:
            return {"name": model, **exact}
        for name, profile in self.models.items():
            if name != "default" and model.startswith(name):
                return {"name": name, **profile}
        return {"name": "default", **self.models.get("default", {"max_effect": "observe"})}

    def match(self, words: list[str], surface: str) -> tuple[Command | None, list[str]]:
        choices = [c for c in self.commands if surface in c.surfaces or "both" in c.surfaces]
        choices.sort(key=lambda c: len(c.words), reverse=True)
        for c in choices:
            if tuple(words[:len(c.words)]) == c.words:
                return c, words[len(c.words):]
        return None, words
