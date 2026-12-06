# Graph-loop implementation contract

## Graph-loop demonstration catalog

**One lifecycle, seven different objectives.** ARC should demonstrate general-purpose governed automation, not six unrelated scripts or a coding-only agent. The graph is the execution contract: an objective links to evidence, capabilities, a bounded plan, policy decisions, executions, independent verification, and the resulting institutional state. A failed verification returns a finding to planning; a blocked approval waits for a human rather than bypassing policy.

The six detailed scenarios below define **target real-dispatcher integrations**. A smaller fixture-only implementation is now available for all six domains plus continuity. It uses deterministic virtual records in a dedicated SQLite database and one fixed execution lifecycle; it is not a replacement for ARC's native policy, dispatcher or ledger. For example, the baseline workspace uses three virtual files rather than physically copying 24 documents, and the engineering baseline evaluates arithmetic fixtures rather than modifying a real program.

```bash
python -m arc_cli.portfolio_graph --db demo.sqlite3 catalog
python -m arc_cli.portfolio_graph --db demo.sqlite3 submit workspace
python -m arc_cli.portfolio_graph --db demo.sqlite3 worker --interval 1
```

In a second terminal, inspect the run and approve its exact plan hash using the procedure in the [persistent graph quickstart](../../docs/PORTFOLIO-GRAPH-QUICKSTART.md). You can also use the [desktop preview](../../docs/PORTFOLIO-DESKTOP.md). The original five-minute synthetic governance exercise remains useful for illustrating authorization and idempotency independently.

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

A run that requires approval pauses and prints the exact request to review; approval and resumption use existing ARC mechanisms rather than an automatic bypass. `replay` is read-only evidence playback, not repeated execution. A new run creates a fresh isolated workspace; cleanup is limited to ARC-owned temporary paths. Use the [implementation contract](../../docs/examples/GRAPH-LOOP-DEMOS.md) for the minimal shared runner, fixture design, lifecycle, test gates and recommended build order.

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

## Native integration gate

Reuse ARC's existing registry, policy, dispatcher, ledger and Library graph for real execution. No second production authority. A fixed fixture graph is not proof of dynamic planning. Persist graph revision, bound approval, node attempt, budget, postcondition and receipt; failed verification generates a finding and a separately authorized bounded plan, never an unbounded retry. Keep fixture files and credentials isolated.
