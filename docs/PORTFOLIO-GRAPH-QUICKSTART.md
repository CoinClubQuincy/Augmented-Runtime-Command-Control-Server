# Portable persistent graph demonstrations

**Maturity: isolated fixture prototype.** These are deterministic, database-backed demonstrations, not live ARC dispatcher integrations or proof of general autonomous planning. They must not be connected to production.

ARC's target architecture keeps objectives and graph state in its runtime, independent of the LLM client. Deterministic nodes can continue while the client is closed; reasoning nodes require an available authorized model. If the runtime host is off, work must pause and recover from durable state when restarted.

## Try it

Python 3.10+; no additional dependencies, credentials, or network required. Use an explicitly selected disposable database.

```bash
python -m arc_cli.portfolio_graph --db demo.sqlite3 catalog
python -m arc_cli.portfolio_graph --db demo.sqlite3 submit continuity
python -m arc_cli.portfolio_graph --db demo.sqlite3 worker --interval 1
```

In a second terminal, list runs, inspect a run, and review its exact plan hash. The worker will pause before execution.

```bash
python -m arc_cli.portfolio_graph --db demo.sqlite3 list
python -m arc_cli.portfolio_graph --db demo.sqlite3 show RUN_ID
python -m arc_cli.portfolio_graph --db demo.sqlite3 approve RUN_ID PLAN_HASH
python -m arc_cli.portfolio_graph --db demo.sqlite3 evidence RUN_ID
```

Close the client terminal after approval, not the worker terminal. A new client can inspect the same run later. The worker may also be stopped and restarted; SQLite commits the fixture output and its node checkpoint in one transaction. This does not install an operating system service or prove survival after host shutdown.

```mermaid
flowchart LR
  O[Observe] --> D[Discover] --> P[Plan] --> A{Exact plan approved?}
  A -->|Wait| A
  A -->|Yes| E[Execute fixture] --> V{Verify}
  V -->|Pass| R[Reconcile]
  V -->|Fail| F[Failed; do not retry blindly]
```

| Demo | Scope | Evidence |
| --- | --- | --- |
| workspace | Classify three virtual files | Copies retain original contents |
| research | Compare three synthetic assertions | Contradiction and source IDs |
| business | Reconcile integer-cent invoices | Exact control totals |
| incident | Change fixture health state | Separate health assertion |
| engineering | Correct arithmetic fixture | Expected outputs |
| capability | Compare two fixture candidates | Proposal only; no activation |
| continuity | Reopen persisted objective | Checkpoint and evidence chain |

## Boundary and next gates

This prototype uses a dedicated SQLite database and fixed data operations. It does not use the existing ARC dispatch, identity or policy mechanisms, modify real files, invoke external commands, or grant authority. Local database access is trusted; the approval hash is a demo guard, not production authentication. Do not connect remote clients or models directly to the database. Events are hash-linked but not signed or tamper-proof against a writer with database access.

The next integration must use ARC's existing registry, policy engine, transactional ledger, provider contracts and verified receipts; there must not be a second production authority. The desktop and MCP clients must call that shared runtime through scoped sessions, not bypass it. Independent process, model switching, restart, security and packaged desktop verification remain release gates.

Run the fixture tests:

```bash
python -m unittest discover -s tests -p 'test_portfolio_graph.py' -v
```
