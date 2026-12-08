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

- **C7 No secrets in transcripts.** The runtime refuses a turn that carries a credential (a bearer, key or password pattern, checked by the runtime's secret detector) and records the refusal without the text. Clients check the same before sending, but the runtime's check is the one that counts. Tool output that a planner sees is not copied into turns unless it passed the same check.

History is kept by default. Each conversation has controls, all done by the runtime and all recorded as events:

- `GET {conversations}/{id}/export` returns the turns as a single JSON document with a sha256 over its canonical bytes.
- `POST {conversations}/{id}/archive` moves it out of the active list. It stays readable and can be restored.
- `DELETE {conversations}/{id}` deletes its turns. The runtime keeps a tombstone (id, title digest, turn count, who deleted it, when). An objective that names it in `origin` keeps its own record.
- `GET {retention}` states the runtime's policy: how long active and archived conversations are kept, and the store's size. Changing the policy is an owner action outside AIP.

Scopes: `conversations:read` and `conversations:write`. Delete needs `conversations:delete`, which a session credential does not hold by default. `approvals:decide` stays separate and is never needed to converse.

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

## 5. Signed decisions

A runtime may require that every approval decision is signed by a device key enrolled in its credential ledger (see `ARC-DESKTOP-AUTHORIZATION-HELPER.md`).

- The approval blocker carries `decision_challenge`: single-use, bound to the approval, expiring within 120 seconds.
- The decide request carries `envelope_canonical` (a string, never re-encoded), `signature` (base64 DER, ECDSA P-256 over SHA-256) and `key_id`.
- The envelope carries `plan_sha256` (equal to `request_hash`), `principal_id`, `signed_at` (within 120 seconds of the runtime's clock) and, when a reason is sent, `reason_sha256`.
- The runtime checks the key in its ledger, the signature over the envelope bytes, every envelope field against the request and the pending approval, and the challenge, which it consumes on first use. The challenge lives in the runtime's existing approval record.
- This covers approvals of objective plans only. Declaring `approvals.signed` is the owner's decision.
- A runtime that declares `approvals.signed` refuses a bearer-only decision with `403 signature_required`.

## 6. Manifest

New `features` values: `session`, `conversations`, `workers`, `approvals.signed`. New `endpoints` keys: `session`, `conversations`, `workers`, `retention`.

## 7. Moving to 0.2

- **Version.** The manifest declares `aip: "0.2"`. Endpoints move to `/aip/v0.2`. A 0.2 runtime may also serve `/aip/v0.1` unchanged for older clients.
- **Backward compatibility.** Every 0.1 document stays valid in 0.2, and every 0.2 addition is optional except where a runtime declares a feature. A 0.1 client against a 0.2 runtime sees only 0.1 behaviour. A runtime that declares `approvals.signed` gives 0.1 clients no way to decide. That is a refusal, not a fallback.
- **Exact plan serialization.** Section 4. The hash is over bytes the runtime sends; nobody re-canonicalizes.
- **Authorization boundaries.** Each endpoint names its scope. No scope grants another. `approvals:decide` is human-only, never combined with `objectives:write`, never needed to converse, and under `approvals.signed` not sufficient without a signature.
- **Conformance.** The suite has two halves. Runtime conformance: fixtures and schemas in `interop/aip` and a runner any runtime can be pointed at. Client conformance: a hostile runtime that serves malformed documents, gaps, oversized replies, other-origin links, tampered artifacts and subjects that do not hash, which a client must refuse.

## Open

- Retention periods for conversation stores. The owner has ruled that history is kept by default with explicit retention, archive, export and delete controls (section 2); the periods themselves are the owner's.
- Credential enrollment: for decisions, the device generates a key and the ledger records only its public part (section 5). Whether session bearers also move to device-generated secrets is open.
- Section 4 is agreed with the runtime owner as `subject_canonical`.
- Section 5 is agreed with the runtime owner. The ledger record kind, the switch to `approvals.signed` and the move to 0.2 are the owner's.
