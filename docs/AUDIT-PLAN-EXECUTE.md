# Audit → Plan → Execute → Maintain

## Purpose

Factory work begins with shared understanding, not manual execution. Every
Pilot, Junior/co-pilot, and worker operates from one evidence-backed plan.

## Required lifecycle

```text
1. audit full
2. context packet
3. Pilot + Junior review evidence and objective
4. plan compile
5. preview / approval / assignment
6. bounded automated execution
7. verification and receipt
8. amendment, rollback, incident, or handoff
9. maintain through event-driven monitoring
```

## Seat behavior

- **Pilot:** owns objective, plan judgment, exceptions, and consequential
  approval. The Pilot does not become a repetitive command runner.
- **Junior/co-pilot:** continuously observes, brings evidence, detects drift,
  drafts amendments, maintains continuity, and enforces its bounded authority.
- **Worker:** may offer a bounded order to a plan or claim an offered order;
  it must read the audit, evidence, verification, rollback, and handoff before
  execution. It cannot alter the plan's authority boundary.
- **Executor/automation:** performs only registered, scoped jobs after policy,
  lock, approval, and budget checks.

## Commands

```bash
arc-spine audit full
arc-spine context packet "objective"
arc-spine --yes plan compile "objective"
arc-spine plan view PLN-...
arc-spine --yes work offer PLN-... "bounded task"
arc-spine work take OFR-...
arc-spine change preview <registered-command>
arc-spine trace <plan|ticket|run>
arc-spine evidence <id>
```

## Automation rules

An automation job carries inputs, target, allowed capability, budget, timeout,
dependency, approval, verification, rollback, retry, and receipt contract.
If verification fails, it compensates only when rollback is explicitly safe;
otherwise it pauses, records a blocker/incident, and wakes Pilot + Junior with
the current context packet. Unavailable or stale source data is never success.

## Maintenance

Junior wakes from meaningful events: deployment, failed check, health alert,
stale source, budget breach, worker failure, approval, device beacon, or
missing receipt. It does not continuously consume context by polling the full
factory. Each wake updates evidence, creates a finding/amendment if necessary,
and exits after its bounded job.
