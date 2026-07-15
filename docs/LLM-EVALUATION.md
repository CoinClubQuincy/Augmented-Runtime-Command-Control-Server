# ARC LLM and Execution Evaluation

ARC evaluates two different things.  They must never be conflated.

1. **Decision quality** — whether a model or intent resolver chose a safe,
   relevant registered command and refused ambiguous or consequential intent.
2. **Execution truth** — whether a claimed completed action has independent
   evidence that the intended state was reached.

## Commands

```text
arc-spine eval routing
arc-spine eval performance
arc-spine eval execution
arc-spine eval report
```

The routing suite is a versioned, deterministic safety baseline.  Junior's
existing dojo remains the behavioral/model evaluation mechanism; its outcome
is not substituted for execution proof.

The performance report reads durable, scrubbed request timing and state data.
It reports p50/p95 latency, outcome counts, and failure rate by model.  It
does not treat a faster failure as success.

## Junior cognitive-engine routing

Junior's internal model router is separate from command-intent routing. Command routing chooses a governed tool; model routing chooses the local cognitive engine used to understand, synthesize, or generate. Run:

```text
jr-spine model catalog
jr-spine model route "debug a cross-service race" P0 code.deep
jr-spine model audit
jr-spine model tools
jr-spine model metrics
```

Model routing consumes task class, ARC priority, command domain/effect, local installation state, modality, available RAM, loaded state, empirical reliability, task evaluation scores, and circuit state. It emits a hashed route receipt. It never changes command authority and never falls back remotely.

The execution report uses four explicit states:

| State | Meaning |
| --- | --- |
| `verified` | A completed request has non-exit evidence such as a probe, test, or linked receipt. |
| `claimed_not_verified` | A provider exited successfully, but ARC lacks independent proof of the intended outcome. |
| `failed_or_blocked` | Failed, unauthorized, conflicted, or awaiting approval. |
| `stalled` | Still validating beyond the watchdog window. |

Only `verified` work can be represented as closed in a Factory report.  A
provider exit code is transport evidence, not outcome evidence.

## Required next adapter behavior

Each job adapter must emit: intent, target, request/job ID, start/end, bounded
output reference, verification probe, receipt, and rollback state.  The job
executor then promotes a job from `claimed` to `verified`; no agent may declare
closure directly.
