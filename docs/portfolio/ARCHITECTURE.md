# Architecture atlas

## System architecture

```mermaid
flowchart TD
  H[Human Command / objectives] --> C[Captain coordination]
  C --> P[Pilots: planning and judgment]
  C --> J[Junior: context and continuity]
  P --> R[Shared registry]
  J --> R
  W[Bounded workers] --> R
  R --> G[Policy / identity / approval / locks]
  G --> D[Dispatcher]
  D --> T[Typed provider adapters]
  D --> L[Transactional ledger]
  T --> V[Outcome evidence]
  V --> L
  L --> F[Factory projections]
  L --> K[Library and capability graph]
  S[Smith integrity inspection] --> K
  S --> C
  K --> P
  F --> J
```

This is the logical architecture, not a claim that every depicted role is packaged as an independent public service. The implementation references below identify the parts available for inspection.

| Component | Responsibility | Reference |
| --- | --- | --- |
| ARC / Junior command views | Discover and invoke registered actions | [CLI](../../arc_cli/cli.py), [registry](../../arc_cli/registry.py) |
| Policy | Govern identities, scope, effects, and authority | [Policy](../../arc_cli/policy.py) |
| Runtime and state | Dispatch, transactional history and resource controls | [Runtime](../../arc_cli/runtime.py), [state](../../arc_cli/state.py) |
| Intent ranking | Rank registered commands against natural-language intent | [Planner](../../arc_cli/planner.py) |
| Captain, Pilots, Junior, workers | Coordination, planning, context, bounded execution | [Lifecycle doctrine](../../docs/AUDIT-PLAN-EXECUTE.md) |
| Factory OS | Shared operational lifecycle and evidence | [Factory implementation](../../arc_cli/factory.py) |
| Library | Assertions, capabilities, artifacts and decisions | [Library implementation](../../arc_cli/library.py) |
| Smith | Independent integrity inspections and findings | [Integrity implementation](../../arc_cli/integrity.py) |
| Acquisition and qualification | Intake, quarantine, inspection and artifact evidence | [Acquisition](../../arc_cli/acquisition.py), [qualification](../../arc_cli/qualification.py) |
| Recovery | Backup and recovery evidence | [Recovery](../../arc_cli/recovery.py) |
| Projection API | Bounded read projections for clients | [API](../../projection_api.py) |

[Expanded architecture atlas](../../docs/portfolio/ARCHITECTURE.md) · [CLI architecture and contracts](../../docs/CLI-ARCHITECTURE.md)

## The operational loop

The intended institution-wide loop is audit → orient → plan → authorize → execute → verify → maintain. The objective is to preserve a plan of record while allowing new evidence to inform subsequent decisions, not to let an agent run indefinitely without constraints.

```mermaid
sequenceDiagram
  participant H as Human / authorized reviewer
  participant P as Planner
  participant G as Policy and resource gates
  participant E as Executor
  participant V as Verification
  participant L as Ledger
  P->>G: Typed request with scope
  G-->>H: Request approval if necessary
  H-->>G: Bound approval or denial
  G->>E: Authorized request
  E->>V: Provider result
  V->>L: Evidence or explicit failure
  L-->>P: Updated context and blockers
```

The complete macro-graph automation loop and agent handoffs require independent end-to-end verification. An architecture diagram or successful isolated demo alone does not establish their operational readiness.

## The Library of Alexandria

ARC's Library treats knowledge as assertions with provenance, confidence, freshness, and historical context rather than treating retrieved material as unquestionable truth. It connects objectives to capabilities and implementations so alternatives can be compared without losing the evidence behind prior decisions.

```mermaid
flowchart LR
  O[Objective] --> OP[Operation] --> C[Capability] --> I[Interface]
  I --> R[Recipe] --> M[Implementation] --> V[Version] --> A[Artifact]
  A --> E[Assertions and evidence]
  E --> Q[Qualification and confidence]
  Q --> C
```

The design covers bitemporal assertions, confidence decay, decision replay, dependency-aware revocation, bounded acquisition, and quarantine. Acquired content is untrusted; neither a source claim nor a successful download authorizes its execution. The documented host controls, catalogs, and storage budgets are environment-specific.

[Library of Alexandria technical specification](../../docs/LIBRARY-OF-ALEXANDRIA.md)

## Factory OS and the evidence plane

Factory OS brings operational work, incidents, builds, infrastructure, handoffs, and receipts into a common lifecycle. The evidence plane represents the source, time, classification and freshness of observations rather than treating missing data as healthy. Projections can expose compact operational views without transferring raw logs or credentials.

ARC distinguishes verified outcomes, claimed but unverified outcomes, failed or blocked outcomes, and stalled work. A successful provider exit code is transport evidence, not sufficient closure evidence.

[Factory OS](../../docs/FACTORY-OS.md) · [Data plane](../../docs/FACTORY-DATA-PLANE.md) · [Evaluation contract](../../docs/LLM-EVALUATION.md)

See [native CLI architecture](../CLI-ARCHITECTURE.md), [continuity](CONTINUITY.md) and [desktop design](DESKTOP-DESIGN.md). The diagrams distinguish target architecture from independently verified implementation.
