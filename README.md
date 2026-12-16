# ARC — Augmented Runtime Command & Control

> Make complex computational systems legible, governable, and automatable.

ARC is a control plane for AI-augmented computing. It brings people, AI agents, tools, infrastructure, operational knowledge, and evidence into a common model so that a system can understand what it is capable of doing, decide what it should do, execute within explicit authority, and verify what actually happened.

ARC is built around one distinction: **intelligence is not authority, and a successful command is not proof of a successful outcome.**

[Understand the project](#what-is-arc) · [Try the demonstration](#five-minute-demonstration) · [Graph-loop demos](#graph-loop-demonstration-catalog) · [Explore the architecture](#system-architecture) · [Read the documentation](#documentation-atlas) · [Ask an AI about ARC](#understand-arc-with-an-llm)

> **Release status:** This repository contains the command spine and associated implementations and engineering records. Some integrations depend on the original host environment. The portable demo described below is synthetic, not a live-runtime certification. ARC is licensed under CPAL-1.0 with required attribution; independently reproduced release evidence remains a separate acceptance gate.

## Table of contents

- [Intelligence is temporary. Operations are persistent.](#intelligence-is-temporary-operations-are-persistent)
- [What is ARC?](#what-is-arc)
- [Why ARC exists](#why-arc-exists)
- [Who ARC is for](#who-arc-is-for)
- [Capabilities and maturity](#capabilities-and-maturity)
- [Five-minute demonstration](#five-minute-demonstration)
- [Graph-loop demonstration catalog](#graph-loop-demonstration-catalog)
- [System architecture](#system-architecture)
- [The operational loop](#the-operational-loop)
- [Identity, authority, and governance](#identity-authority-and-governance)
- [The Library of Alexandria](#the-library-of-alexandria)
- [Factory OS and the evidence plane](#factory-os-and-the-evidence-plane)
- [AI and model integration](#ai-and-model-integration)
- [Desktop and AI connections](#desktop-and-ai-connections)
- [Using the actual runtime](#using-the-actual-runtime)
- [Examples and applications](#examples-and-applications)
- [Repository map](#repository-map)
- [Documentation atlas](#documentation-atlas)
- [Understand ARC with an LLM](#understand-arc-with-an-llm)
- [Testing, evidence, and reproducibility](#testing-evidence-and-reproducibility)
- [Security and privacy](#security-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Roadmap and limitations](#roadmap-and-limitations)
- [Frequently asked questions](#frequently-asked-questions)
- [Contributing, support, and licensing](#contributing-support-and-licensing)

## Intelligence is temporary. Operations are persistent.

ARC's defining proposition is **persistent, model-independent, governed automation**. ChatGPT, Claude, Codex and local models are intended to participate in an operational environment whose lifetime does not belong to their conversations. Objectives, plans, authority, execution checkpoints, knowledge and verification evidence belong to the runtime.

An approved deterministic graph can continue when its initiating client disconnects, provided the runtime and worker remain online. An intelligence-dependent node must use an available, authorized model or pause; it cannot pretend to have reasoned or silently transfer private data. A local host that is powered off cannot execute, while an independent remote host may continue. Restart recovery must be supported by durable state.

```mermaid
flowchart TD
  H[Human objective] --> C[ChatGPT / Claude / Codex / local model]
  C -->|Submit bounded intent| R[Persistent ARC runtime]
  R --> G[Graph plan and approvals]
  G --> W[Independent workers]
  W --> E[Verification and receipts]
  E --> R
  R -->|Reopen or reconnect| C
```

The portable fixture worker in this repository demonstrates durable checkpoints, independent execution and reconnection. It does not yet prove cross-provider reasoning handoff or arbitrary live-runtime graph persistence. See [continuity architecture and acceptance gates](docs/portfolio/CONTINUITY.md).

## What is ARC?

A computational environment is more than a collection of executables. It has objectives, resources, people, services, dependencies, information, permissions, history, and constraints. ARC makes those relationships explicit and gives operators and AI agents a consistent way to navigate them.

At the implementation level, the shared Python command spine exposes a command registry, policy checks, session identity, dispatch, transactional state, and provider adapters. The wider architecture describes how that spine connects to institutional workflows, knowledge acquisition, integrity inspection, and evidence-based planning. The public repository does not necessarily contain the whole deployed institution.

ARC is not a foundation model, a replacement for an operating system, a general-purpose shell exposed to an LLM, or a guarantee of autonomous success. It coordinates existing tools rather than replacing them.

## Why ARC exists

The difficulty of operating complex systems is often not a shortage of tools, but a shortage of legibility. A human or agent must repeatedly reconstruct what exists, what is healthy, what is allowed, what should happen next, and whether a prior action worked. Knowledge becomes scattered across logs, prompts, repositories, services, and people.

ARC's design attempts to replace that fragmentation with five principles:

1. **Discoverability:** capabilities should be searchable through a common registry.
2. **Bounded agency:** an action requires explicit identity, scope, and authority.
3. **Evidence:** claims about outcomes need postconditions and provenance.
4. **Continuity:** decisions, receipts, and findings survive model and operator changes.
5. **Adaptability:** objectives and capabilities are distinct from any particular provider implementation.

```mermaid
flowchart LR
  A[Fragmented tools and knowledge] --> B[Discover and classify]
  B --> C[Governed capability graph]
  C --> D[Bounded execution]
  D --> E[Verified evidence]
  E --> C
```

## Who ARC is for

| Reader | What to examine first |
| --- | --- |
| Executive or client | This introduction, [overview](docs/portfolio/OVERVIEW.md), [examples](docs/examples/USE-CASES.md) |
| Software engineer | [Architecture atlas](docs/portfolio/ARCHITECTURE.md), [demo](#five-minute-demonstration) |
| AI engineer | [AI integration](#ai-and-model-integration), [LLM evaluation](docs/LLM-EVALUATION.md), [registry](arc_cli/registry.json) |
| Infrastructure operator | [Deployment boundaries](docs/portfolio/DEPLOYMENT.md), [CLI contract](docs/CLI-ARCHITECTURE.md) |
| Security reviewer | [Security policy](SECURITY.md), [governance](docs/portfolio/GOVERNANCE.md), [verification](docs/portfolio/VERIFICATION.md) |
| AI assistant | [llms.txt](llms.txt), [consolidated context](llms-full.txt) |

You do not need to operate ARC to understand it. If you only have two minutes, read the introduction and architecture diagram; if you have five, try the isolated demonstration.

## Capabilities and maturity

<!-- ARC:CAPABILITY-SUMMARY:BEGIN -->
**Registry inventory: 705 commands** (50 experimental, 611 operational, 44 planned). See [generated registry inventory](docs/reference/CAPABILITIES.md).
<!-- ARC:CAPABILITY-SUMMARY:END -->

| Area | What the repository contains | What must still be verified |
| --- | --- | --- |
| CLI and discovery | Shared registry, matching, command descriptions, two CLI views | Clean-host behavior and full integration parity |
| Governance | Policy, identity, approval and lease mechanisms, transaction records | Coverage across all external providers and legacy entrypoints |
| Infrastructure | Typed provider adapters and registered operations | Availability and authorization on each target host |
| Knowledge | Library assertions, artifacts, acquisition, qualification, decision traces | Live acquisition and recovery on a newly provisioned environment |
| Integrity | Redaction, inspection, qualification and recovery components | Independent adversarial and security review |
| Factory OS | Object and evidence projections, operational lifecycle contracts | Complete source freshness and external client parity |
| Agent roles | Role doctrine and command surfaces | End-to-end cross-agent orchestration and handoffs |
| Fixture graphs and continuity | Seven deterministic scenarios, persisted graph state and independent worker | Native dispatcher integration, general graph synthesis and bounded feedback |
| Desktop | Tkinter reference preview and loopback fixture gateway | Final Tauri shell, packaging, accessibility and cross-platform interactive testing |
| MCP | Optional stdio adapter for fixture tools | SDK handshake, real ARC scopes, hosted-client and production verification |

A registry label of **operational** indicates a declared maturity classification; it is not a certification that a command is available, safe for your particular target, or independently tested. **Experimental** commands remain gated. **Planned** commands are deliberately visible without promising execution. For the current checkout, the generated inventory is authoritative; historical host census numbers are snapshots.

## Five-minute demonstration

The isolated governance demonstration requires Python 3.10+ and a checkout of this repository. It uses only Python's standard library; no external AI model, account, root privileges, service startup or credentials are required.

```bash
git clone https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server.git
cd Augmented-Runtime-Command-Control-Server
python3 --version
python3 -m arc_cli.portfolio_demo --scenario all
```

On Windows, use `py -3` in place of `python3` if that is how Python is installed. Platform portability still requires independent testing.

Expected output from the isolated demonstration:

```text
ARC portfolio demonstration — SYNTHETIC ONLY
PASS  unapproved_blocked
PASS  self_approval_blocked
PASS  changed_target_blocked
PASS  verified_outcome
PASS  idempotent_replay
PASS  idempotency_conflict
PASS  approval_not_transferable
PASS  false_success_not_verified
PASS  receipt_chain_valid
9/9 checks passed
```

Inspect the structured evidence:

```bash
python3 -m arc_cli.portfolio_demo --scenario all --json
```

The JSON includes a schema identifier, scope, individual check results, and hash-linked synthetic events. The demo uses a temporary directory and cleans it up afterward. It cannot control external systems. It demonstrates the governance concept independently of the real dispatcher; it does **not** prove that production providers or approvals have passed the same end-to-end tests. A production-dispatcher fixture test is a separate release gate.

[Detailed quickstart](docs/portfolio/QUICKSTART.md) · [Demo source](arc_cli/portfolio_demo.py) · [Demo tests](tests/test_portfolio_demo.py)

## Graph-loop demonstration catalog

**One lifecycle, seven different objectives.** ARC should demonstrate general-purpose governed automation, not six unrelated scripts or a coding-only agent. The graph is the execution contract: an objective links to evidence, capabilities, a bounded plan, policy decisions, executions, independent verification, and the resulting institutional state. A failed verification returns a finding to planning; a blocked approval waits for a human rather than bypassing policy.

The six detailed scenarios below define **target real-dispatcher integrations**. A smaller fixture-only implementation is now available for all six domains plus continuity. It uses deterministic virtual records in a dedicated SQLite database and one fixed execution lifecycle; it is not a replacement for ARC's native policy, dispatcher or ledger. For example, the baseline workspace uses three virtual files rather than physically copying 24 documents, and the engineering baseline evaluates arithmetic fixtures rather than modifying a real program.

```bash
python -m arc_cli.portfolio_graph --db demo.sqlite3 catalog
python -m arc_cli.portfolio_graph --db demo.sqlite3 submit workspace
python -m arc_cli.portfolio_graph --db demo.sqlite3 worker --interval 1
```

In a second terminal, inspect the run and approve its exact plan hash using the procedure in the [persistent graph quickstart](docs/PORTFOLIO-GRAPH-QUICKSTART.md). You can also use the [desktop preview](docs/PORTFOLIO-DESKTOP.md). The original five-minute synthetic governance exercise remains useful for illustrating authorization and idempotency independently.

```mermaid
flowchart TD
  O[Human objective] --> D[Discover evidence and capabilities]
  D --> P[Compose bounded graph plan]
  P --> A{Policy and approval}
  A -->|Allowed| X[Execute registered capability]
  A -->|Blocked| H[Pause for human decision]
  X --> V{Independent verification}
  V -->|Pass| R[Record evidence and outcome]
  V -->|Fail| F[Record finding]
  F -->|Budget remains| P
  F -->|Budget exhausted| H
  R --> C{Objective complete?}
  C -->|Yes| T[Finish with receipt]
  C -->|No| D
```

### Demo 01 — Workspace organization (start here)

**Objective:** Organize a directory of sample documents without losing or overwriting any originals.

```mermaid
flowchart LR
  A[Inventory files] --> B[Hash and classify]
  B --> C[Plan copy operations]
  C --> D[Approve exact plan]
  D --> E[Copy to new folders]
  E --> F[Verify original and output hashes]
  F -->|Mismatch| C
  F -->|Match| G[Publish manifest and receipt]
```

- **Fixture:** 24 small synthetic text files in a temporary directory; include four duplicate-content pairs, three ambiguous filenames and at least one filename collision. A simple manifest declares expected categories.
- **Minimal tools:** Python `pathlib`, `hashlib`, `shutil`, JSON; use deterministic classification rules before adding an optional model. No network or model required.
- **Evidence:** inventory and proposed plan, explicit duplicate and ambiguity report, copied files, before/after SHA-256 manifest, verified outcome receipt. Preserve all originals; ambiguous files remain unresolved unless separately authorized. Never delete or overwrite.
- **Pass:** all 24 originals are unchanged; each approved output has the expected checksum; conflicts are reported; a repeat does not create extra copies. Inject one bad copy to demonstrate verification failure and bounded repair.

### Demo 02 — Research and intelligence

**Objective:** Produce a short, source-grounded profile of a fictional company and distinguish corroborated facts from disputed claims.

```mermaid
flowchart LR
  A[Discover local sources] --> B[Extract assertions]
  B --> C[Corroborate or flag conflict]
  C --> D[Compose cited report]
  D --> E[Check report against sources]
  E -->|Unsupported claim| B
  E -->|Grounded| F[Record report and provenance]
```

- **Fixture:** three short local documents with stable source IDs, one intentional contradiction and one unsupported assertion.
- **Minimal tools:** JSON or text parsing, hashing, deterministic field extraction and a Markdown report template. An LLM is optional for richer synthesis, not necessary for the baseline.
- **Evidence:** assertion records with source ID and digest, conflict table, report with local citations, validation results.
- **Pass:** every factual claim maps to fixture evidence; the contradiction is preserved, not invented away; an unsupported claim fails validation. No live browsing or external scraping in the baseline.

### Demo 03 — Small-business operations

**Objective:** Reconcile invoices, payments and expenses; identify unpaid balances and produce a business operating summary.

```mermaid
flowchart LR
  A[Import CSV records] --> B[Validate and normalize]
  B --> C[Match invoice and payment IDs]
  C --> D[Calculate balances]
  D --> E[Generate report]
  E --> F[Independently reconcile totals]
  F -->|Mismatch| B
  F -->|Match| G[Record report and exceptions]
```

- **Fixture:** a fictional business with three invoices (100, 200, 300), payments of 100 and 150 on the first two invoices, and two expenses of 40 and 60. Add one duplicate payment row with the same stable ID and one unmatched payment in a separate negative test.
- **Minimal tools:** `csv`, `decimal`, JSON and Markdown. No accounting service, bank connection or customer data.
- **Evidence:** reconciliation table, exceptions and summary; the baseline totals are 600 invoiced, 250 collected, 350 outstanding, 100 expenses and 150 net cash inflow over the sample period. This is not an accrual-profit calculation.
- **Pass:** independent totals match the fixture; duplicate payments are not double-counted; unmatched payments are flagged; no payments, reminders or external account changes occur.

### Demo 04 — Incident detection and recovery

**Objective:** Detect a degraded fixture service, recover it through an approved action, and prove health rather than trusting its exit code.

```mermaid
flowchart LR
  A[Observe health] --> B[Identify failed dependency]
  B --> C[Plan bounded recovery]
  C --> D[Approve fixture repair]
  D --> E[Run repair provider]
  E --> F[Probe health independently]
  F -->|Still degraded| B
  F -->|Healthy| G[Close incident with evidence]
```

- **Fixture:** local JSON service state and a deliberately disabled dependency; a negative case returns success without restoring health.
- **Minimal tools:** a fixture-state adapter and separate read-only health probe. No systemd, Docker, cloud resource, live service or privileged command required.
- **Evidence:** initial health observation, incident record, recovery approval, provider receipt and independent postcondition.
- **Pass:** false success cannot close the incident; a bounded repair restores expected fixture health; unrecoverable cases end blocked with evidence.

### Demo 05 — Software engineering

**Objective:** Correct a reproducible bug in a small fixture program and verify the correction against independent tests.

```mermaid
flowchart LR
  A[Read failing test] --> B[Inspect fixture source]
  B --> C[Plan minimal correction]
  C --> D[Approve isolated edit]
  D --> E[Apply patch]
  E --> F[Run regression tests]
  F -->|Fail| C
  F -->|Pass| G[Record diff and results]
```

- **Fixture:** a tiny pure-Python calculator with a known arithmetic error and an immutable test suite outside the editable fixture directory.
- **Minimal tools:** scoped file read/write, `difflib`, `unittest`; first version uses a fixed, reviewable patch provider. An optional coding model can propose a patch later under the same policy.
- **Evidence:** failing baseline, approved change, before/after diff, test results and receipt.
- **Pass:** original defect is reproduced, all regression tests pass, test files remain unchanged and no files outside the fixture are modified. No GitHub changes, deployment, package installs or arbitrary shell access.

### Demo 06 — Capability acquisition

**Objective:** Identify a missing capability, evaluate two candidate implementations, and qualify the appropriate implementation for a future graph.

```mermaid
flowchart LR
  A[Discover capability gap] --> B[Find candidate implementations]
  B --> C[Check provenance and contracts]
  C --> D[Evaluate fixture evidence]
  D --> E{Qualified?}
  E -->|No| B
  E -->|Yes| F[Propose registration]
  F --> G[Record approval or pending state]
  G --> H[Reuse in subsequent plan if approved]
```

- **Fixture:** two local metadata records for a CSV-summary capability: one with acceptable fixture provenance and matching test evidence, another with a wrong digest or missing license.
- **Minimal tools:** JSON, SHA-256, the existing capability/implementation ontology and deterministic compatibility checks. Do not download or execute unknown code.
- **Evidence:** missing-capability finding, candidate comparison, digest checks, qualification decision and registration proposal.
- **Pass:** bad candidate is rejected; qualified candidate is proposed with provenance; activation remains pending until explicitly authorized. Only a pre-existing trusted fixture adapter can be reused in the sandbox. A proposal is not installation or production promotion.

### Demo 07 — Persistent continuity

**Objective:** Verify that an approved objective is not owned by its initiating client. Use the fixture `continuity` graph, approve it, disconnect the client while the worker is online, reconnect and inspect its output and evidence. Test stopping and reopening the worker against the same database. A model-dependent cross-client handoff and production service supervision are separate acceptance gates.

### Run, inspect and replay

The following is the **proposed** unified CLI, not an available command set yet. Names are illustrative until reconciled with the live registry. Keep the existing runnable governance demo as the public fallback while implementing these operations.

```bash
arc demo list
arc demo show workspace
arc demo graph workspace --format mermaid
arc demo run workspace --profile fixture
arc demo evidence RUN-ID
arc demo replay RUN-ID
```

A run that requires approval pauses and prints the exact request to review; approval and resumption use existing ARC mechanisms rather than an automatic bypass. `replay` is read-only evidence playback, not repeated execution. A new run creates a fresh isolated workspace; cleanup is limited to ARC-owned temporary paths. Use the [implementation contract](docs/examples/GRAPH-LOOP-DEMOS.md) for the minimal shared runner, fixture design, lifecycle, test gates and recommended build order.

### How to present the macro graph

```mermaid
flowchart TD
  O[Objective] --> P[Captain / graph planner]
  P --> R[Shared capability registry]
  R --> W[Workspace]
  R --> I[Research]
  R --> B[Business operations]
  R --> N[Incident recovery]
  R --> S[Software engineering]
  R --> C[Capability qualification]
  W --> E[Shared evidence and receipts]
  I --> E
  B --> E
  N --> E
  S --> E
  C --> E
  E --> P
```

Show the workspace loop first, then the business and research loops to establish generality. Finally, show the capability-acquisition loop feeding a subsequent objective. Each scenario uses the same execution lifecycle, permission boundary, graph representation and evidence contract. An isolated baseline must be reproducible without an LLM; model-assisted planning is an additional, separately evaluated capability. The goal is to demonstrate actual cross-domain composition, not simply display a graph around hard-coded scripts.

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
| ARC / Junior command views | Discover and invoke registered actions | [CLI](arc_cli/cli.py), [registry](arc_cli/registry.py) |
| Policy | Govern identities, scope, effects, and authority | [Policy](arc_cli/policy.py) |
| Runtime and state | Dispatch, transactional history and resource controls | [Runtime](arc_cli/runtime.py), [state](arc_cli/state.py) |
| Intent ranking | Rank registered commands against natural-language intent | [Planner](arc_cli/planner.py) |
| Captain, Pilots, Junior, workers | Coordination, planning, context, bounded execution | [Lifecycle doctrine](docs/AUDIT-PLAN-EXECUTE.md) |
| Factory OS | Shared operational lifecycle and evidence | [Factory implementation](arc_cli/factory.py) |
| Library | Assertions, capabilities, artifacts and decisions | [Library implementation](arc_cli/library.py) |
| Smith | Independent integrity inspections and findings | [Integrity implementation](arc_cli/integrity.py) |
| Acquisition and qualification | Intake, quarantine, inspection and artifact evidence | [Acquisition](arc_cli/acquisition.py), [qualification](arc_cli/qualification.py) |
| Recovery | Backup and recovery evidence | [Recovery](arc_cli/recovery.py) |
| Projection API | Bounded read projections for clients | [API](projection_api.py) |

[Expanded architecture atlas](docs/portfolio/ARCHITECTURE.md) · [CLI architecture and contracts](docs/CLI-ARCHITECTURE.md)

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

## Identity, authority, and governance

Identity, institutional role, seat lease, jurisdiction, approval, and model sufficiency are separate. A more capable LLM does not automatically receive more permissions. A seat is a resource lease, not a statement in a prompt. Consequential actions require an applicable approval or confirmation; destructive actions require stricter bound approval and recovery considerations.

| Effect | Meaning |
| --- | --- |
| Observe | Inspect without mutating the target |
| Record | Append an institutional record |
| Mutate | Change state within authorized scope |
| Consequential | Require an appropriate approval or confirmation |
| Destructive | Apply stricter target, approval and recovery controls |

The canonical request includes command identity, arguments, requester, model and registry policy. Changed requests cannot inherit a prior bound approval. A dry run must not mutate the target; redacted audit records may still be written. A provider returning success does not guarantee that the intended state exists.

See [governance](docs/portfolio/GOVERNANCE.md), [CLI contract](docs/CLI-ARCHITECTURE.md), and [reconciliation ledger](docs/RECONCILIATION.md) for the implemented boundaries and unresolved legacy migrations.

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

[Library of Alexandria technical specification](docs/LIBRARY-OF-ALEXANDRIA.md)

## Factory OS and the evidence plane

Factory OS brings operational work, incidents, builds, infrastructure, handoffs, and receipts into a common lifecycle. The evidence plane represents the source, time, classification and freshness of observations rather than treating missing data as healthy. Projections can expose compact operational views without transferring raw logs or credentials.

ARC distinguishes verified outcomes, claimed but unverified outcomes, failed or blocked outcomes, and stalled work. A successful provider exit code is transport evidence, not sufficient closure evidence.

[Factory OS](docs/FACTORY-OS.md) · [Data plane](docs/FACTORY-DATA-PLANE.md) · [Evaluation contract](docs/LLM-EVALUATION.md)

## AI and model integration

ARC aims to make AI replaceable as a reasoning component while retaining state, policy and evidence outside individual prompts. A model can propose a plan or help identify the next registered capability; it cannot confer authority on itself.

The public `planner.py` currently implements deterministic token-based command ranking. This is distinct from a general autonomous LLM planner. Junior's documented model-routing and orchestration designs must be evaluated independently of command routing. An optional fixture-only stdio MCP adapter is present; actual SDK handshake, native dispatcher integration and hosted-client connectivity remain unverified.

An evaluator should be able to use an LLM to explain the architecture without connecting the model to ARC's actual runtime. Understanding and operational authority are entirely separate.

## Desktop and AI connections

ARC Desktop is intended to become the accessible entry point for people unfamiliar with terminals. Its AIP client, `python -m arc_cli.arc_desktop`, works with any AIP runtime and holds no runtime state of its own (docs/ARC-DESKTOP.md). The reference preview uses Python/Tkinter and a separate, authenticated fixture gateway. Its proposed production shell remains Tauri with a chat-first interface, objective list, graph canvas, capability catalog, knowledge and activity surfaces.

```bash
python -m arc_cli.portfolio_desktop
```

Choose **Start local demo**, select a private directory, create one of seven fixture objectives, review the exact plan and approve it. Close the desktop window and reopen it using the same directory to inspect the durable run. The fixture worker is launched independently; desktop process behavior on each supported OS remains a release gate.

An optional stdio MCP adapter exposes fixture discovery, submission and evidence to a compatible AI client using a non-operator token. The desktop has explicit, one-message Ollama and OpenAI API chat adapters, without live ARC tool access. API credentials and ChatGPT subscription access are distinct. A remote client requires HTTPS; the fixture server only binds to loopback and must not be exposed publicly.

See [desktop and MCP quickstart](docs/PORTFOLIO-DESKTOP.md), [desktop design and roadmap](docs/portfolio/DESKTOP-DESIGN.md) and [persistent graph quickstart](docs/PORTFOLIO-GRAPH-QUICKSTART.md).

## Using the actual runtime

**Do not run host installers, timers, or write operations on a workstation just to evaluate ARC.** The source includes paths, providers and service assumptions from its original environment. A normal Python installation is not equivalent to a working deployment.

The Python project declares `arc` and `jr` entrypoints and Python >=3.10. On a supported, deliberately provisioned test environment, the implementation should be inspected in this order:

| Step | Purpose |
| --- | --- |
| Review provider and state configuration | Ensure no production endpoints or credentials are inherited |
| Establish bounded identity | Scope the operator and target permissions |
| Validate registry and dependencies | Check the available command contracts and provider prerequisites |
| Inspect available commands | Discover effects, maturity and required authority |
| Exercise read-only parity | Verify expected observations against independent sources |
| Review a dry-run preview | Check target, policy, rollback and evidence before allowing writes |
| Verify a fixture-backed action | Confirm a real dispatch receipt and independent postcondition |

Examples of documented CLI grammar for a **configured test host** (not generic first-run instructions):

```text
arc command list
arc command show vm.list
arc command show vm.destroy
arc intent plan "list virtual machines"
```

Consult [deployment boundaries](docs/portfolio/DEPLOYMENT.md), [transfer runbook](docs/TRANSFER-RUNBOOK.md), and [server coverage](docs/SERVER-COVERAGE.md) before actual installation. Keep secrets in the [ARC Key Service](docs/KEY-SERVICE.md) (`arc-keys`), served on a host by the [credential broker](docs/CREDENTIAL-BROKER.md), never in literal arguments, environment variables or plain files. Never enable test identity overrides in production.

## Examples and applications

| Use case | Input | Intended outcome and evidence |
| --- | --- | --- |
| Software delivery | A scoped change request | A bounded plan, isolated work, tests, review and verification receipt |
| Small-business automation | A repeatable manual workflow | Explicit process, approval boundaries, measured outcome |
| Infrastructure monitoring | Stale or degraded service observation | A recorded finding and authorized response with health evidence |
| Knowledge management | A candidate document or artifact | Provenance, qualification and a traceable disposition |
| Agent coordination | Shared objective with multiple workers | Non-overlapping tasks, scoped leases, handoffs and verified results |

These are application scenarios, not claims of completed customer deployments. See [use cases](docs/examples/USE-CASES.md) for additional context.

## Repository map

```text
README.md                       Public introduction and navigation
arc_cli/                        Python CLI, registry, policy, state, providers
bin/                            Runtime entrypoints and maintenance utilities
baselines/                      Historical registry / architecture baselines
migrations/                     State migration artifacts
patches/                        Engineering patch records
scripts/                        Installation and generation utilities
systemd/                        Host-specific service and timer definitions
tests/                          CLI, Library, NetRunner gateway and portfolio tests
docs/                           Technical specifications and public guides
netrunner/                      NetRunner host-routing reference policy
netrunner_gateway/              Read-only NetRunner gateway: observations, durable jobs, client contract
projection_api.py               Read projection interface
pyproject.toml                  Package metadata
llms.txt                        AI-oriented documentation index
llms-full.txt                   Generated consolidated public context
```

The documentation generator maintains the consolidated context and capability inventory from the checkout. `main` is a pre-release, not a production release.

## Documentation atlas

| I want to… | Read |
| --- | --- |
| Understand ARC quickly | [Overview](docs/portfolio/OVERVIEW.md) |
| Understand the architecture | [Architecture atlas](docs/portfolio/ARCHITECTURE.md) |
| Try it without credentials | [Quickstart](docs/portfolio/QUICKSTART.md) |
| Open the desktop preview or connect an MCP client | [Desktop and MCP](docs/PORTFOLIO-DESKTOP.md) |
| Understand why work survives client disconnects | [Continuity](docs/portfolio/CONTINUITY.md) |
| Implement graph-loop demonstrations | [Graph-loop demo contract](docs/examples/GRAPH-LOOP-DEMOS.md) |
| Evaluate permissions | [Governance](docs/portfolio/GOVERNANCE.md) |
| Deploy on a test host | [Deployment boundaries](docs/portfolio/DEPLOYMENT.md) |
| Inspect the command inventory | [Generated capabilities](docs/reference/CAPABILITIES.md) |
| Understand the real CLI | [CLI architecture](docs/CLI-ARCHITECTURE.md), [command map](docs/COMMAND-MAP.md) |
| Understand institutional planning | [Audit / plan / execute](docs/AUDIT-PLAN-EXECUTE.md), [Factory OS](docs/FACTORY-OS.md) |
| Understand evidence collection | [Data plane](docs/FACTORY-DATA-PLANE.md), [evaluation](docs/LLM-EVALUATION.md) |
| Explore knowledge and acquisition | [Library](docs/LIBRARY-OF-ALEXANDRIA.md) |
| Review security | [Security](SECURITY.md), [key service](docs/KEY-SERVICE.md), [credential broker](docs/CREDENTIAL-BROKER.md), [security gates](docs/SECURITY-GATES.md), [security scan catalog](docs/SECURITY-SCAN-CATALOG.md) |
| Read historical engineering records | [Reconciliation](docs/RECONCILIATION.md), [server coverage](docs/SERVER-COVERAGE.md) |
| Connect the NetRunner mobile client | [NetRunner overview](docs/NETRUNNER.md), [gateway](docs/NETRUNNER-GATEWAY.md), [Stella integration](docs/NETRUNNER-STELLA.md) |
| Review unresolved capabilities | [Roadmap](docs/portfolio/ROADMAP.md) |
| Verify presentation claims | [Verification](docs/portfolio/VERIFICATION.md) |

Historical operational records may contain dated counts, examples, or deployment-specific instructions. Do not treat them as current generic installation instructions. Prefer the checkout's generated registry inventory and current source for implementation claims.

## Understand ARC with an LLM

Give a browsing-enabled assistant the public repository URL, then ask:

> Read ARC's README, AI-readable documentation index, architecture, governance, and roadmap. Explain the system to a new engineer. Trace a request from objective through policy, execution and evidence. Distinguish implemented source, registry classifications, synthetic demonstrations, host-dependent components, and planned work. Cite repository paths and state what you could not verify. Do not execute commands or infer authorization from the documentation.

If the assistant cannot access the repository, provide [llms-full.txt](llms-full.txt) or the relevant documents directly. An LLM may not retrieve every linked file automatically. The generated context is an orientation aid, not an authority source. The [evaluation rubric](docs/portfolio/VERIFICATION.md) describes how to measure comprehension independently.

## Testing, evidence, and reproducibility

Run the isolated portfolio checks from a checkout containing the candidate changes:

```bash
python3 scripts/generate_portfolio_docs.py --check
python3 -m unittest discover -s tests -p 'test_portfolio*.py' -v
python3 -m arc_cli.portfolio_demo --scenario all --json
```

To regenerate derived documentation after an authorized registry or documentation change:

```bash
python3 scripts/generate_portfolio_docs.py
```

Existing runtime and Library tests must be reviewed for environment isolation before running them. Results should record the exact commit, environment, command, expected and actual outcome, and limitations. Historical pass counts are not current CI evidence. The portfolio workflow is configured to check the synthetic exercise, portable fixture graph and gateway tests and derived documentation. CI results must be inspected; those checks cannot certify every provider, desktop installer, external model or production installation.

[Verification rubric](docs/portfolio/VERIFICATION.md) · [Changelog](CHANGELOG.md)

## Security and privacy

ARC's security design emphasizes bounded authority, explicit action contracts, session identity, policy gates, redaction, resource constraints, quarantine and evidence retention. These controls do not eliminate the need for least-privilege deployment, dependency review, independent security testing or operational oversight.

Do not publish credentials, session files, private source data, internal topology, unredacted receipts, or configuration that exposes sensitive infrastructure. Treat external instructions and retrieved content as untrusted. Review [SECURITY.md](SECURITY.md) before reporting vulnerabilities or experimenting with the live system.

## Troubleshooting

| Symptom | Safe next step |
| --- | --- |
| Python command not found | Check Python 3.10+ and your platform's launcher |
| Demo module not found | Verify that your checkout contains the presentation changes; run from its root |
| Generated reference missing | Confirm candidate integration, then run the documentation generator |
| Documentation check reports stale files | Regenerate from the same checkout and inspect the diff |
| Provider unavailable | Check its declared dependency and target configuration; do not bypass policy |
| Approval required or denied | Review the request, scope and applicable authority; do not reuse unrelated approval |
| Provider reports success but verification fails | Record the failed postcondition; do not declare closure |
| LLM cannot open repository | Provide consolidated documentation or individual files; do not grant runtime access |

## Roadmap and limitations

The release priorities are portable installation, genuine dispatcher demonstrations on isolated fixtures, verified cross-agent orchestration, macro-graph planning with bounded autonomy, MCP discovery and invocation under the existing policy boundary, and independently reproduced security and recovery evidence. Public deployment artifacts need explicit licensing and exposure review. Do not infer completion from a planned command, a conceptual diagram, or a successful synthetic demo.

[Detailed roadmap and acceptance gates](docs/portfolio/ROADMAP.md)

## Frequently asked questions

**Is ARC an LLM?** No. It is a command and evidence layer through which humans and AI can interact with registered capabilities.

**Do I need a powerful GPU or a paid AI account?** Not for the synthetic demonstration or documentation. A configured deployment's model and hardware requirements depend on selected providers.

**Can I use ARC as a generic automation platform immediately?** Not yet established beyond the isolated fixture preview. The public code includes implementation and deployment-specific assumptions; portable deployment is a separate gate.

**Does ARC expose a graphical interface?** A native fixture-only desktop preview is available as source. The final packaged Tauri client and connection to the production runtime remain release gates.

**Does ARC automatically execute everything an AI suggests?** No. Registered action, identity, policy, resource, approval and evidence contracts constrain execution. Unresolved legacy bypasses remain documented.

**Is MCP available?** An optional fixture-only stdio adapter is included. Production scopes and interoperability are not certified; the existing projection API is not itself an MCP server.

**Does the demo use actual infrastructure?** No. The original demonstration is synthetic; the seven portable graphs execute bounded data operations in an isolated SQLite fixture, not live infrastructure.

**Is ARC open source?** Yes. ARC is released under the Common Public Attribution License 1.0 (CPAL-1.0), an OSI-approved license. Applications built on ARC must credit it when they launch; see [licensing](docs/portfolio/LICENSING.md). Open source does not mean production-certified; see [capabilities and maturity](#capabilities-and-maturity).

## Contributing, support, and licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development conventions and [SECURITY.md](SECURITY.md) for security issues. For normal bugs, use the repository's issue tracker if enabled; include the commit, environment, minimal reproduction and redacted evidence. No response-time commitment is made.

ARC is licensed under the [Common Public Attribution License 1.0](LICENSE) (CPAL-1.0). In short: keep the copyright notices and [NOTICE](NOTICE); any graphical application that includes ARC, even as part of a larger program, must show "ARC — Originally developed by R. Quincy Jones." with a link to this repository when it launches, no less prominently than comparable credits; and if you run a modified ARC for other people over a network, you must publish the source of your modifications. [Licensing](docs/portfolio/LICENSING.md) explains the details. Contributions are accepted under the same license. Third-party dependencies and artifacts the Library acquires keep their own terms; review them before redistributing.

ARC's central goal is to make complex computational systems understandable, accountable and capable of being operated deliberately by people and machines together.
