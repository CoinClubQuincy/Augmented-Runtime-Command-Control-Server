# Proposal: AIP 0.2 extensions for a human control surface

Status: **draft for agreement with the ARC Runtime owner.** Nothing here changes `interop/aip`. The shared protocol changes only when both sides agree, and then through the protocol's own version and checksums.

ARC Desktop is an AIP client and keeps no runtime state of its own. AIP 0.1 covers objectives, events, approvals, artifacts and evidence. Three things Desktop has been asked to provide have no AIP surface yet: conversations with planners, a view of the calling credential, and worker visibility. This proposal adds them as optional features a runtime declares in its manifest. A client that does not see a feature does not use it.

## 1. `session`: what this credential is

`GET {session}` returns the authenticated client as the runtime sees it:

```json
{ "client_id": "tk-0123456789abcdef", "name": "ARC Desktop", "principal": "human",
  "scopes": ["objectives:read-all", "objectives:write"], "expires_at": "2027-01-06T00:00:00Z" }
```

- Desktop can show expiry and scope truthfully instead of guessing from 403s.
- It reveals nothing a holder of the token could not already learn.
- It never returns the token or its digest.

## 2. `conversations`: talking to planners without giving them authority

Resources:

- `POST {conversations}` with `{client_request_id, title, planner: {skills, constraints}}` returns a conversation. The runtime picks the planner by role, skill and constraint (rule R6), never by provider.
- `GET {conversations}` and `GET {conversations}/{id}`.
- `POST {conversations}/{id}/messages` with `{client_request_id, text}` adds a message from the calling principal.
- `GET {conversations}/{id}/messages?after=` returns messages in order: `seq` starts at 1 and rises by exactly 1, like events.

A message is:

```json
{ "conversation_id": "cv-1", "seq": 4, "at": "...", "author": {"kind": "planner", "capability": "planner.local"},
  "text": "...", "proposal": { "objective-request ..." } }
```

Rules:

- **C1 Talk is not authority.** Nothing said in a conversation starts work, approves anything or widens `max_effect`. A planner's `proposal` is an objective request that becomes an objective only when a client holding `objectives:write` submits it.
- **C2 Provenance.** An objective created from a proposal carries `origin: {conversation_id, seq}`. This is the one change to the objective-request schema, and it is optional.
- **C3 Authorship is the token's.** A human message is attributed to the authenticated principal. An `agent` token cannot post as `human`.
- **C4 The runtime owns memory.** Transcripts live in the runtime (ADR-0049: external models never own identity, authority or memory). A planner model receives the conversation for each turn; it does not keep it.
- **C5 Same failure rules.** Size limits, error codes and idempotent `client_request_id` behave as they do for objectives.

Scopes: `conversations:read` and `conversations:write`. `approvals:decide` stays separate and is never needed to converse.

## 3. `workers`: read-only visibility

`GET {workers}` lists the runtime's worker seats:

```json
{ "id": "seat-...", "role": "executor", "occupant": {"class": "local-model", "capability": "..."},
  "state": "idle|working|blocked|offline", "objective_id": "ob-...", "since": "..." }
```

- Delegation stays inside objectives. A client asks for roles; the runtime assigns seats.
- Desktop shows seats; it never addresses a worker directly.
- Scope: `workers:read`.

## 4. Manifest

New `features` values: `session`, `conversations`, `workers`. New `endpoints` keys of the same names.

## Questions for the runtime owner

1. Does ARC Runtime's native profile already have a conversation or transcript store, or a seat registry, that these should map onto, rather than adding new ones?
2. Should `session` ship first, on its own? It is small and closes the "security visibility" gap for Desktop.
3. Are you happy for this proposal to live in `docs/proposals/` until both sides agree, then move into `interop/aip` as 0.2?
