# Unified Arc / Junior CLI architecture

Status: design freeze after whole-box audit; local spine v0.5 conforms to the implemented
subset. Remaining provider migrations are tracked in `RECONCILIATION.md`.

## 1. Product statement

`arc` is the primary joystick for the institution and the entire box. `jr` is Junior's
native console over the same command graph. A human pilot, copilot, worker, timer, or
adapter should never have to scan the filesystem to learn what exists.

```text
human / pilot / copilot / worker / timer / adapter
                         |
                    arc or jr
                         |
       parse -> resolve -> authorize -> lock -> execute
                         |
        validate -> evidence -> receipt -> state -> output
                         |
      legacy scripts / Python / systemd / Docker / AWS / devices
```

The root commands own grammar and governance. Existing tools remain providers until
their behavior is safely migrated behind shared libraries.

## 2. One registry, two views

There is one canonical registry. Each action has an immutable ID. `arc` exposes the full
graph according to the caller's permissions; `jr` filters and relabels that graph for
Junior without copying command definitions.

Examples:

```text
arc system status                 whole-box situation
arc seat acquire planner          role concurrency
arc work approve WO-0007          pilot action
arc service logs ollama           provider-neutral operations
arc product test --suite unit     product operation
arc fleet publish pi-node-01      governed device operation

jr status                         Junior identity/runtime state
jr ask "..."                      governed knowledge
jr work propose ...               copilot proposal
jr arc commands --allowed         Junior's allowed view of the whole box
jr intent plan "..."              produce a governed job graph
```

## 3. Command grammar

The durable shape is:

```text
<surface> [global options] <noun> <verb> [object] [options]
```

Rules:

- Nouns are stable institution concepts, not implementation names.
- Verbs are consistent: `list`, `show`, `status`, `create`, `update`, `delete`, `start`,
  `stop`, `run`, `plan`, `approve`, `reject`, `verify`, `logs`, `events`, `doctor`.
- Read and write subcommands are separate registry actions.
- Destructive actions use explicit verbs; they are never hidden behind `manage`.
- Every command supports `--help`; every inspectable object supports `--json`.
- `--dry-run` has one meaning: perform validation and authorization, but cause no target
  mutation. It may append a redacted audit event.
- Legacy aliases are discoverable but never canonical.

## 4. Top-level namespace map

| Namespace | Scope |
|---|---|
| `context` | one bounded machine-readable orientation packet for an AI or human |
| `command` | list/search/describe the registry and capability graph |
| `identity` | caller, session, role, authority, environment |
| `seat` | executor/planner/theorist/worker acquisition and release |
| `captain` | brief, log, handoff, portfolio state |
| `plan` | plan-of-record and executable job graphs |
| `finding` | tickets, severity, lifecycle, evidence links |
| `work` | propose, approve, claim, check, verify, complete |
| `audit` | investigations and spawned artifacts |
| `receipt` | evidence records and verification |
| `approval` | pending checkpoints, approve/reject/resume |
| `job` | orchestrated runs, steps, retry, cancel, rollback |
| `junior` | identity, state, ask, trace, focus, memory, board |
| `model` | list, status, load/unload, benchmark, grade |
| `corpus` | sources, preflight, ingest, index, search, quarantine |
| `loop` | mode, initiatives, cadence, run history |
| `governor` | resource state, queues, locks, budgets |
| `company` | unified company doctrine, manifold ontology, automation authority, lifecycles, projections, growth |
| `product` | product status, repo, build, lint, test, deploy gates |
| `data` | AWS, GA4, GSC, logs, metrics, resources, costs |
| `growth` / `seo` / `cost` | product operating truth |
| `expansion` | coverage atlas and ETL expansion state |
| `system` | hardware, OS, lifecycle, inventory, dependencies |
| `service` | systemd and provider-neutral service operations |
| `stack` / `container` | Swarm, Compose, host containers |
| `network` / `vpn` | listeners, routes, firewall, WireGuard, Tailscale |
| `storage` / `backup` | mounts, capacity, snapshots, restore |
| `security` / `vault` | controls, scans, findings, secret names/rotation |
| `vm` | images, create, list, snapshot, destroy |
| `fleet` / `device` | enroll, status, task, publish, beacon, verify, retire |
| `browser` / `mobile` | browser farm, Android farm, Metro/Appium |
| `library` | bitemporal operational memory; legacy knowledge-service state remains a provider |
| `assertion` | untrusted observations, corroboration, contradiction, expiry, investigation |
| `capability` / `recipe` / `pack` | provider-neutral outcomes and governed execution DAGs |
| `implementation` / `version` / `artifact` | qualified reserve and content identities |
| `decision` / `learning` | replayable orientation and append-only outcome evidence |
| `msc` | Managed System Contracts and portfolio validation |
| `toolchain` | runtime/framework availability and version drift |

## 5. Action descriptor contract

Every leaf action in the registry must contain:

| Field | Meaning |
|---|---|
| `id`, `path`, `aliases` | stable identity and grammar |
| `summary`, `owner`, `domain`, `tags` | discovery metadata |
| `provider`, `operation`, `argv` | implementation adapter, never opaque shell text |
| `maturity` | planned, experimental, operational, deprecated |
| `input_schema`, `output_schema` | typed request and stable result |
| `effect` | observe, record, mutate, consequential, destructive |
| `s_level`, `permission_classes` | Junior jurisdiction requirements |
| `roles`, `seat` | institutional authority requirements |
| `targets` | target type and registry/scope requirement |
| `approval` | none, confirmation, pilot, command, signed manifest |
| `resource_class`, `lock` | concurrency and resource governance |
| `preconditions` | health, dependencies, credentials, work state |
| `dry_run`, `idempotent`, `timeout` | execution behavior |
| `env` | extra environment variable names (or `PREFIX_*`) the provider may receive; credential-like names are refused |
| `evidence`, `receipt`, `audit_event` | mandatory record contract |
| `rollback`, `emergency_stop` | recovery contract |
| `redactions` | secret/PII-safe input and output handling |
| `availability_probe` | how `doctor` knows the action is usable |
| `legacy` | old executable/subcommand compatibility route |

Registration fails if a mutating action omits evidence, rollback declaration, authority,
or target constraints. "No rollback" must be explicit and raises the approval tier.

Programs ARC starts never inherit its environment. They receive a constructed one
(`arc_cli/procenv.py`): locale, `PATH`, `HOME`, temporary directories and the Windows
basics; ARC's own non-secret configuration pointers (`ARC_*`, `XDG_*`) when the program is
an ARC component or a registered provider; and the names the registry entry lists in
`env`. Identity and approval switches (`ARC_SESSION_TOKEN`, `ARC_TRUST_ENV_IDENTITY`,
`ARC_ACTOR`, and the rest) are never passed on. A credential-like name (token, secret,
password, key, auth socket, connection URL) is passed only when one call site in the code
names it exactly, never through a prefix or a registry entry; credentials come from the
key service. `tests/test_procenv.py` fails if any runtime `subprocess` call omits `env=`.

## 6. Identity, seats, and authority

These dimensions remain separate:

1. **Identity** — authenticated caller/session (`human:q`, `pilot:claude`,
   `copilot:junior`, `worker:<id>`, `timer:<unit>`, `adapter:<id>`).
2. **Role** — institutional office (Command, Captain, Pilot, Copilot, Worker, Tool).
3. **Seat** — singleton concurrency lease (Executor, Planner, Theorist, Worker).
4. **Jurisdiction** — S0-S5 and target/action scope.
5. **Permission classes** — ownership, administrative, contractual, technical, legal.
6. **Approval** — a durable decision by an authority distinct from the requester.

No `--actor pilot` assertion grants authority. The dispatcher resolves identity from a
session credential and verifies the required live seat. Theorist/ticketer permissions do
not imply Executor permissions. Technical root/sudo access does not imply authorization.

## 7. Effects and confirmation

| Effect | Default behavior |
|---|---|
| Observe | execute; audit metadata only; redact output |
| Record | append to institutional state; reversible by compensating event |
| Mutate | require role/seat/preconditions; dry-run available |
| Consequential | require durable approval or explicit interactive confirmation |
| Destructive | require typed target, dry-run, Command/pilot policy, and recovery proof |

Non-interactive callers cannot answer prompts. They must present an approval ID bound to
the exact canonical request hash. Approval cannot be reused after input, target, artifact,
or policy changes.

The implemented hash includes command ID, ordered arguments, requester identity, model,
and the full registry fingerprint. Approvals are transactional, one-time, expiring, and
require an approver identity distinct from the requester.

## 8. Execution lifecycle

```text
request
  -> canonicalize + hash
  -> authenticate identity
  -> resolve action descriptor
  -> validate typed input
  -> resolve seat + S-level + five permission classes + target scope
  -> evaluate approval
  -> check dependencies and resource budget
  -> acquire action/resource/target locks
  -> append start event
  -> run provider with bounded environment and timeout
  -> validate output/evidence
  -> append result event and receipt
  -> release locks
  -> emit stable envelope
```

Provider exceptions and missing tools are failures, never successful no-ops.

## 9. Stable output envelope

All commands can emit JSON with this shape:

```json
{
  "schema": "arc.result/v1",
  "request_id": "REQ-...",
  "command_id": "work.approve",
  "ok": true,
  "state": "completed",
  "effect": "mutate",
  "actor": {"id": "pilot:claude", "role": "pilot", "seat": "planner"},
  "target": {"type": "work-order", "id": "WO-0007"},
  "started_at": "...",
  "duration_ms": 12,
  "data": {},
  "evidence": [],
  "receipt": null,
  "warnings": [],
  "error": null
}
```

Human output is rendered from this envelope. Exit codes are stable: usage, unavailable,
unauthorized, approval-required, conflict/lock, deferred/resource, failed, partial, and
success must be distinguishable.

## 10. State and concurrency

- One shared transactional store allocates IDs and records request/job/artifact state.
- JSONL may remain an export/event format, but not the only concurrency mechanism.
- Seat leases include identity, session, PID/unit, acquired time, expiry, renewals, and
  fencing token.
- Every state transition validates its previous state.
- Locks are ordered to avoid deadlock: seat -> resource -> target -> artifact.
- Timers enter through the same dispatcher and cannot bypass resource governance.
- Work completion requires claimed state, matching worker/seat, all required checks,
  evidence validation, and a handback receipt.

The local implementation uses SQLite WAL for requests, sessions, approvals, events, and
expiring resource locks. Live legacy JSONL remains an export/provider format, not the CLI's
concurrency authority.

## 11. Provider adapters

Initial adapters:

- `process`: fixed executable + argument vector, scrubbed environment
- `python`: importable function contract, not arbitrary script invocation
- `systemd`: unit list/status/start/stop/restart/logs
- `docker`: stack/service/container operations
- `libvirt`: VM lifecycle
- `http`: allowlisted endpoint with method/body schema
- `aws`: fixed service/operation/query with credential profile
- `filesystem`: bounded read/write operations
- `ledger`: transactional institutional artifacts
- `ollama`: model/chat/embed lifecycle
- `fleet`: enrolled target + signed artifact protocol

Arbitrary shell strings are not registry providers.

## 12. Discovery and context

`arc command list/search/show` replaces filesystem scanning. `arc context` emits a bounded
orientation packet containing identity, seats, mode, initiatives, current plan, priority
work, health, active incidents, available commands, policy summary, and freshness. It
links to larger artifacts rather than embedding the whole box.

Discovery supports filters for role, seat, effect, domain, provider, maturity, availability,
and Junior authority. Shell completion is generated from the same registry.

## 13. Compatibility and migration

1. Inventory and register every current leaf subcommand.
2. Introduce read-only discovery/context/doctor first.
3. Route existing scripts as explicit providers.
4. Add identity, policy, locks, result envelopes, and evidence around providers.
5. Replace unsafe backends with shared library operations.
6. Turn flat commands into compatibility shims that call `arc`.
7. Make direct backend execution an internal/debug path, not normal operation.
8. Move Junior orchestration to registry IDs and provider adapters.

The root dispatcher may not claim a command is governed while a commonly used legacy
path bypasses the governing check.

## 14. Definition of done

- Every observed subsystem and executable leaf is registered or explicitly excluded.
- Registry validation finds no missing authority/effect/evidence fields.
- Arc and Junior resolve the same command ID to the same contract.
- Pilot, copilot, worker, human, timer, and adapter authorization tests pass.
- Missing providers and stale dependencies fail closed.
- Read commands never mutate target state.
- Consequential commands cannot run without a bound approval.
- Every mutation has an event; every completed consequential action has evidence.
- `arc context --json` is sufficient for a new pilot to orient without filesystem scan.
- Legacy aliases, docs, help, completions, and schemas are generated from the registry.
