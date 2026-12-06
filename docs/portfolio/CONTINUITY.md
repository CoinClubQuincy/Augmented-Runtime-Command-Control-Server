# Persistent execution and model-independent continuity

**Principle:** intelligence is a replaceable participant, not the runtime owner. Closing a chat, context window or model client must not delete an authorized objective.

```mermaid
flowchart TD
 U[Human or AI client] --> O[Durable objective]
 O --> P[Versioned graph plan]
 P --> A{Policy and budget}
 A -->|Authorized| W[Independent worker]
 A -->|Needs decision| H[Approval inbox]
 H --> A
 W --> V{Independent postcondition}
 V -->|Pass| R[Receipt and checkpoint]
 V -->|Fail| F[Finding and bounded recovery]
 F --> P
 R --> O
```

## Implemented fixture baseline

SQLite stores fixed objective plans, exact approvals, node progress, fixture outputs and hash-linked events. A separately running worker advances approved deterministic nodes without client requests. The worker can be reopened against the same state. A fixture cancellation or stop is an explicit operator action. The database is not a production authentication system.

## Production architecture to implement

| Capability | Required contract |
| --- | --- |
| Persistent run | Stable objective ID, immutable graph revision, durable checkpoint, terminal state and receipt |
| Scheduler | Durable time/event trigger, missed-run policy, idempotency key, owner, timezone and resource limits |
| Parallel work | Dependency graph, resource leases, fencing tokens, bounded concurrency and fair scheduling |
| Pause and resume | Stop at explicit safe boundary; preserve in-flight uncertainty; re-verify before retry |
| Model handoff | Provider identity, allowed context, explicit consent, available model and capability selection |
| Model failover | Only preauthorized providers; no automatic data-residency change; reasoning nodes pause if unavailable |
| Budgets | Per-objective CPU, memory, token, monetary, time and retry limits; stop before exceeded |
| Emergency stop | Revoke future execution leases, cancel safe work and record partial outcomes |
| Notifications | Completion, failed verification, approval required, resource or provider unavailable |
| Recovery | Restart checkpoint, idempotent replay, independently verified actual external state; no duplicate consequential effects |

Closing a client differs from shutting down the runtime host. No local execution occurs while the host is off. Use a separately powered remote runtime for that requirement. Deterministic fixture execution is not general intelligence. Production graph steps must use the existing native ARC authority model and ledger rather than the fixture state store.
