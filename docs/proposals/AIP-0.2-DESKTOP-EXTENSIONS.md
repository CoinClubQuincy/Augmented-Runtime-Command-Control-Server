# Proposal: AIP 0.2 extensions for a human control surface

Status: **draft for agreement with the ARC Runtime owner.** Nothing here changes `interop/aip`. The shared protocol changes only when both sides agree, and then through the protocol's own version and checksums.

ARC Desktop is an AIP client and keeps no runtime state of its own. AIP 0.1 covers objectives, events, approvals, artifacts and evidence. Three things Desktop has been asked to provide have no AIP surface yet: conversations with planners, a view of the calling credential, and worker visibility. This proposal adds them as optional features a runtime declares in its manifest. A client that does not see a feature does not use it.

## 0. Agreed so far with the runtime owner

Each extension is a **view of a store the runtime already has**. None adds a store, a scheduler, a registry or an authentication system.

| Extension | Backed by (live profile) |
| --- | --- |
| `session` | the runtime's existing credential record for the caller |
| `conversations` | the runtime's existing conversation sessions |
| `workers` | the runtime's seat registry and worker-progress observer |

Also agreed:
- Rules C1–C4.
- `session` ships first.
- This file stays in `docs/proposals/` until both sides agree. It then moves into `interop/aip` as 0.2 with new checksums, after the owner approves.
- A live runtime authenticates AIP clients with its existing credential system. `arc_cli/aip_tokens.py` serves the fixture profile only.

AIP 0.1's manifest lists `features` and `endpoints` as closed sets, so a 0.1 runtime cannot declare these extensions. Until 0.2, a client probes for them: `GET <objectives base>/session` answering 404 means the runtime does not offer it. The fixture runtime serves `session` this way.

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

- `POST {conversations}` with `{client_request_id, title?, with?, planner?: {skills, constraints}}` returns a conversation. The runtime picks the planner by role, skill and constraint (rule R6), never by provider.
- `GET {conversations}` and `GET {conversations}/{id}`.
- `POST {conversations}/{id}/turns` with `{client_request_id, text, refs?}` adds a turn from the calling principal. `refs` may name objectives.
- `GET {conversations}/{id}/turns?after=&limit=` returns turns in order: `seq` starts at 1 and rises by exactly 1, like events. Reads are always paged and indexed. A conversation store can be very large, and a long unpaged read can block its writers.
- `POST {conversations}` may name `with`: `"arc"` (the runtime itself) or `"worker:<id>"`. The runtime delivers turns to a worker one at a time, under a single-writer lease on that worker's session. The client never addresses a worker any other way.

A turn is:

```json
{ "conversation_id": "cv-1", "seq": 4, "at": "...", "author": {"kind": "planner", "capability": "planner.local"},
  "text": "...", "proposal": { "objective-request ..." } }
```

Rules:

- **C1 Talk is not authority.** Nothing said in a conversation starts work, approves anything or widens `max_effect`. A planner's `proposal` is an objective request that becomes an objective only when a client holding `objectives:write` submits it.
- **C2 Provenance.** An objective created from a proposal carries `origin: {conversation_id, seq}`. This is the one change to the objective-request schema, and it is optional.
- **C3 Authorship is the token's.** A human message is attributed to the authenticated principal. An `agent` token cannot post as `human`.
- **C4 The runtime owns memory.** Transcripts live in the runtime (ADR-0049: external models never own identity, authority or memory). A planner model receives the conversation for each turn; it does not keep it.
- **C5 An approval is never a turn.** Decisions go through `approvals` with the exact hash; a runtime refuses a conversational "approve".
- **C6 Same failure rules.** Size limits, error codes and idempotent `client_request_id` behave as they do for objectives.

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

## 4. Approval subject: show exactly what the hash binds

AIP 0.1 gives `action.request_hash` but not the document it hashes. A client can show the plan and the hash side by side, but it cannot prove the plan it shows is the one the hash binds.

Proposal: an approval action may carry `subject_canonical`, a JSON **string** holding the exact canonical bytes the runtime hashed (section 11 canonical JSON, UTF-8). The rule is `request_hash == "sha256:" + hex(sha256(utf8(subject_canonical)))`.

A client:
1. hashes the string's UTF-8 bytes as received;
2. refuses to offer a decision when that hash differs from `request_hash`;
3. only then parses the string and shows it as the thing being approved;
4. sends back exactly that `request_hash`.

The subject is a string, not an object, so the client never re-canonicalizes it. Canonical JSON differs between languages in number formatting (`1.0` and `1`, `1e21` and `1e+21`) and in key order for keys outside the Basic Multilingual Plane, so re-encoding could make an honest subject fail verification.

A runtime whose approvals bind a plan hash sets `subject_canonical` to that plan, in the form it hashed.

## 5. Manifest

New `features` values: `session`, `conversations`, `workers`. New `endpoints` keys of the same names.

## Open

- Retention for conversation stores, before heavy client use. This is the owner's ruling.
- Credential enrollment by digest: the device generates the secret and the runtime's issuer records only its digest. This waits on a founder decision.
- Section 4 is agreed with the runtime owner as `subject_canonical`.
