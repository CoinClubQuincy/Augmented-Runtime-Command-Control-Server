# Reconciliation ledger

This ledger separates inconsistencies resolved at the unified CLI boundary from unsafe
legacy behavior that still requires provider migration or host deployment. The CLI does
not label an unresolved backend invariant as complete.

## Resolved in the shared spine

| Audit inconsistency | Unified rule |
|---|---|
| No root command | One registry and dispatcher power both `arc` and `jr`. |
| Tool-level safety was too coarse | Every leaf has its own effect, roles, seat, approval, and evidence contract. |
| Role strings could be asserted | Environment role/actor/seat values are ignored outside test mode; bounded bearer sessions resolve institutional identity. |
| Model and authority were conflated | Model sufficiency is advisory/automation policy; role, seat, and approval remain independent. |
| Missing tools could become successful no-ops | Planned/missing providers fail before execution. |
| JSONL was the concurrency mechanism | SQLite WAL owns requests, sessions, approvals, events, and expiring locks; JSONL is export only. |
| Confirmation was ephemeral | Approvals bind the full registry fingerprint and exact request, require a distinct approver, expire, and are consumed once. |
| Seat holder could be caller-supplied | `seat acquire/release` injects the resolved actor ID; singleton requirements read live holder leases. |
| Every operator rescanned the box | `context`, command discovery, doctor, dependency inventory, and framework inventory expose one bounded map. |
| Junior aliases drifted | Both surfaces resolve the same immutable command IDs; `jr findings list` no longer duplicates its backend verb. |
| Context regenerated a slow sitrep | Context reads the canonical cached sitrep and points to the explicit refresh command. |
| Server capabilities outside Arc were invisible | Eighteen server subsystems now have registered status/discovery surfaces and generic governed object families. |
| Transfer readiness was implicit | `arc transfer status` reports public entry points, maturity counts, coverage gaps, and read/write-front readiness. |
| Dynamic targets could inject provider options | Registered argument contracts reject leading-option injection and constrain target forms. |
| Session credentials could leak into providers or ledgers | Identity assertions are stripped from provider environments; tokens, secret-shaped arguments, and captured output are redacted or omitted durably. |

## Still requiring backend or host migration

| Audit inconsistency | Required convergence work |
|---|---|
| Direct legacy commands bypass the dispatcher | Install `arc`/`jr`, then convert public legacy entry points to compatibility shims. |
| Junior orchestration simulates most tool dispatch and treats relative tools loosely | Replace workflow steps with registry command IDs and consume CLI receipts. |
| `arc-work done` has weak completion validation | Move work state transitions into the transactional ledger and require checks, matching worker seat, evidence, and handback. |
| Audit/finding references and MSC fields are weak or incomplete | Add typed schemas, foreign keys, atomic transitions, and migration validation. |
| Backup timers collide at 03:30 | Give backup operations one shared resource lock and stagger or merge the units. |
| Junior documentation and live jurisdiction differ | Reconcile S0-S5 doctrine, then encode each command's permission classes and jurisdiction. |
| Fleet tasks allow arbitrary IP/shell and publish uses broad sync deletion | Require enrolled device IDs, signed typed operations, scoped manifests, and rollback receipts. |
| Reboot and other direct scripts trust asserted roles | Make the installed dispatcher the public path; providers receive a verified request context. |
| Product status/test/deploy and corpus status are only mapped | Implement typed adapters and evidence validators before changing their maturity from planned. |

## Activation gate

Local implementation and tests are complete for the spine subset. Host activation is not
performed from this repository automatically because it modifies canonical runtime paths.
Before activation: back up existing `jr`, install side-by-side, run read-only parity tests,
switch aliases, then migrate write paths one provider at a time with rollback.
