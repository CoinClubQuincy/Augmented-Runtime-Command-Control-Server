from __future__ import annotations

import re
from typing import Any

from .policy import EFFECT_ORDER
from .registry import Command, Registry


STOP = {"a", "an", "and", "for", "i", "in", "of", "on", "please", "the", "to", "with"}
SYNONYMS = {
    "machines": "vm", "machine": "vm", "virtual": "vm", "vms": "vm",
    "health": "status", "inspect": "show", "display": "show", "get": "show",
    "remove": "destroy", "delete": "destroy", "snapshots": "backup",
    "jobs": "work", "tasks": "work", "findings": "finding",
}


def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {SYNONYMS.get(word, word) for word in words if word not in STOP}


def rank_intent(reg: Registry, text: str, model: str, limit: int = 5) -> dict[str, Any]:
    query = _tokens(text)
    profile = reg.model_profile(model)
    ranked: list[tuple[float, Command]] = []
    excluded = {"intent.plan", "intent.execute", "intent.submit"}
    for cmd in reg.commands:
        if cmd.id in excluded or cmd.maturity == "planned":
            continue
        path = _tokens(cmd.path)
        description = _tokens(f"{cmd.id} {cmd.summary} {cmd.domain}")
        score = 4 * len(query & path) + len(query & description)
        if cmd.path.lower() == text.lower().strip():
            score += 12
        if score:
            ranked.append((float(score), cmd))
    ranked.sort(key=lambda item: (-item[0], item[1].path))
    candidates = []
    for score, cmd in ranked[:limit]:
        sufficient = EFFECT_ORDER[cmd.effect] <= EFFECT_ORDER[profile["max_effect"]]
        candidates.append({
            "command_id": cmd.id, "path": cmd.path, "summary": cmd.summary,
            "effect": cmd.effect, "seats": cmd.raw.get("seats", []),
            "role": cmd.raw.get("role"), "score": score,
            "model_sufficient_autonomously": sufficient,
        })
    unambiguous = bool(candidates) and (len(candidates) == 1 or candidates[0]["score"] >= candidates[1]["score"] + 3)
    return {
        "intent": text, "model": model, "model_profile": profile,
        "unambiguous": unambiguous, "selected": candidates[0] if unambiguous else None,
        "candidates": candidates,
    }
