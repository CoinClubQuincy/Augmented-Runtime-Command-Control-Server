"""Explore Mode simulations: real ARC rules on fixture data, entirely in memory.

The graph demonstrations call the fixture worker's own ``graph``, ``fixture``, ``perform``,
``verify`` and ``digest`` functions, and reproduce ``Store.tick`` and ``Store.evidence`` without a
database. Nothing here opens a file, socket or process, reads a credential or calls a model.
"""
from __future__ import annotations

from .portfolio_graph import CATALOG, STAGES, digest, fixture, graph, perform, verify
from .explore_content import ACTORS, EFFECTS

SIMULATED_RUN = "explore-simulated-run"
VARIANTS = {
    "normal": "Approve the exact plan",
    "unapproved": "Do not approve",
    "drift": "Change the plan after submission",
    "bad-output": "Executor reports a wrong result",
}


def _event(events, node, payload):
    previous = events[-1]["hash"] if events else None
    events.append({"node": node, "payload": payload, "previous": previous,
                   "hash": digest([SIMULATED_RUN, node, payload, previous])})


def run_frames(name: str, variant: str = "normal") -> list[dict]:
    """Play one fixture graph stage by stage, as the worker would, and return each frame.

    A frame holds every stage's state (pending, done, waiting, failed), the receipts so far,
    the run status and a sentence explaining the step.
    """
    if name not in CATALOG or variant not in VARIANTS:
        raise ValueError("unknown demonstration")
    plan = graph(name)
    source = fixture(name)
    plan_hash = digest([SIMULATED_RUN, plan])
    events: list[dict] = []
    states = {s: "pending" for s in STAGES}
    frames = []

    def frame(status, text):
        frames.append({"states": dict(states), "events": [dict(e) for e in events], "status": status, "text": text})

    _event(events, "submitted", {"plan_hash": plan_hash})
    frame("queued", f"Objective submitted: {plan['objective']}. The plan is fingerprinted so it cannot quietly change.")
    approval = None
    output = None
    for i, stage in enumerate(STAGES):
        current = graph(name)
        if variant == "drift" and stage == "plan":
            current = dict(current, objective=current["objective"] + " (edited)")
        if digest([SIMULATED_RUN, current]) != plan_hash or digest(source) != plan["fixture_digest"]:
            states[stage] = "failed"
            _event(events, "failed", {"reason": "plan or fixture drift"})
            frame("failed", "The plan changed after it was submitted, so its fingerprint no longer matches. ARC stops rather than finish a different job.")
            return frames
        if stage == "execute" and approval != plan_hash:
            states[stage] = "waiting"
            _event(events, "awaiting_approval", {"plan_hash": plan_hash})
            frame("awaiting_approval", "Execution needs approval of this exact plan. Nothing has changed yet.")
            if variant == "unapproved":
                frames.append(dict(frames[-1], text="Without approval the run simply waits. It does not time out into acting on its own."))
                return frames
            approval = plan_hash
            _event(events, "authorized", {"plan_hash": plan_hash, "authority": "simulated operator"})
            frame("queued", "Approved. The approval records the plan fingerprint, so it only covers this plan.")
        payload = {"plan_hash": plan_hash}
        status = "queued"
        if stage == "observe":
            payload["fixture_digest"] = digest(source)
            text = "Observe: record a fingerprint of the input exactly as found."
        elif stage == "discover":
            payload["capability"] = plan["capability"]
            text = f"Discover: the capability needed is “{plan['capability']}”."
        elif stage == "plan":
            payload["nodes"] = plan["nodes"]
            text = "Plan: the stages and their order are recorded as part of the receipt."
        elif stage == "execute":
            output = perform(name, source)
            if variant == "bad-output":
                output = _corrupt(output)
            payload["output_digest"] = digest(output)
            text = "Execute: the registered action runs and reports a result. That report is not yet proof."
        elif stage == "verify":
            try:
                valid = verify(name, source, output)
            except (KeyError, TypeError, ValueError, AttributeError):
                valid = False
            payload["verified"] = valid
            if not valid:
                states[stage] = "failed"
                _event(events, stage, payload)
                frame("failed", "Verify: an independent check of the result against the original input failed. ARC records the failure instead of claiming success.")
                return frames
            text = "Verify: an independent check against the original input confirms the result."
        else:
            status = "verified"
            payload["output_digest"] = digest(output)
            text = "Reconcile: the verified result is recorded. The run is finished because the check passed, not because a program exited."
        states[stage] = "done"
        _event(events, stage, payload)
        frame(status, text)
    return frames


def _corrupt(output):
    """A plausible-looking wrong result, to show verification catching a bad report."""
    if isinstance(output, dict) and output:
        key = sorted(output)[0]
        return dict(output, **{key: "reported done"})
    return {"result": "reported done"}


def chain_valid(events: list[dict]) -> bool:
    """The same check as Store.evidence(): every receipt links to and fingerprints the one before."""
    previous = None
    for e in events:
        if e["previous"] != previous or digest([SIMULATED_RUN, e["node"], e["payload"], previous]) != e["hash"]:
            return False
        previous = e["hash"]
    return True


def tamper(events: list[dict], index: int) -> list[dict]:
    """Quietly edit one receipt's contents without fixing its fingerprint."""
    edited = [dict(e) for e in events]
    edited[index] = dict(edited[index], payload=dict(edited[index]["payload"], edited=True))
    return edited


def request_fingerprint(command: str, target: str, requester: str) -> str:
    """A fingerprint of an exact request, as ARC binds approvals to the canonical request."""
    return digest({"command": command, "target": target, "requester": requester})


def approval_covers(approved: dict, current: dict) -> bool:
    return request_fingerprint(**approved) == request_fingerprint(**current)


_ORDER = {e[0]: i for i, e in enumerate(EFFECTS)}
_ACTOR_MAX = {a[0]: a[2] for a in ACTORS}


def govern(actor: str, effect: str, approved: bool) -> tuple[str, str]:
    """Simplified policy.authorize(): the actor's effect ceiling first, then approval for consequential work."""
    if _ORDER[effect] > _ORDER[_ACTOR_MAX[actor]]:
        return "refused", f"This actor may go up to “{_ACTOR_MAX[actor]}” on its own, not “{effect}”. Its own confidence does not change that."
    if effect in ("consequential", "destructive") and not approved:
        return "needs-approval", "Allowed for this actor, but a person must approve this exact request first."
    if effect == "destructive":
        return "allowed", "Allowed: approved, with the exact target recorded and a recovery path required."
    return "allowed", "Allowed within this actor's ceiling. A receipt is written either way."


def match_request(request: str) -> tuple[str, str, str] | None:
    """The registered command a sample request maps to, or None when ARC has no such action."""
    from .explore_content import SAMPLE_COMMANDS, SAMPLE_REQUESTS
    for text, command in SAMPLE_REQUESTS:
        if text == request:
            if command is None:
                return None
            effect, summary = SAMPLE_COMMANDS[command]
            return command, effect, summary
    raise ValueError("not a sample request")


ARTIFACT_STAGES = ("downloaded", "quarantined", "inspected", "qualified")


def may_run_artifact(stage: str, approved: bool) -> tuple[bool, str]:
    """Acquired content is untrusted: only a qualified artifact, with approval, may be used."""
    if stage != "qualified":
        return False, f"Refused: the artifact is only “{stage}”. A download, or its source's own claims, never authorizes running it."
    if not approved:
        return False, "Qualified, but using it is still a governed action. It needs approval like any other."
    return True, "Allowed: qualified with recorded evidence, and approved. The decision is kept so it can be replayed or revoked."


FACTORY_EVENTS = {
    "reported": ("claimed", "A program reported success. Until something checks, ARC files it as claimed, not verified."),
    "checked": ("verified", "An independent check confirmed the intended state exists. Now it counts as verified."),
    "check-failed": ("failed", "The check found the state missing. ARC records a failure with the reason, not a success."),
    "silent": ("stalled", "No update for longer than expected. Missing data is not treated as healthy; ARC flags it as stalled."),
}
