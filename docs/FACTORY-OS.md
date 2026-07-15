# ARC Factory OS

## Purpose

ARC Factory OS is the single governed control plane for Bureauify-server. It is
the authority boundary and continuity record for humans, Pilots, Junior,
workers, builds, deployments, incidents, evidence, and factory infrastructure.
It does **not** replace Docker, AWS, GitHub, Xcode, or Junior: those are
adapters and execution substrates behind one policy, event, and receipt model.

## Non-negotiable invariants

1. **One command graph.** `arc-spine`, `jr-spine`, admin, mobile, and watch
   consume the same versioned objects and events.
2. **One plan of record.** A change is associated with an intent, plan, ticket,
   runbook, or incident before consequential execution.
3. **Seats are leases, not prompts.** Pilot/Planner/Executor singleton locks
   and bounded workers are enforced outside model text.
4. **Evidence or it did not happen.** Every consequential transition has an
   immutable receipt, source freshness, actor, request hash, and handoff.
5. **Adapters fail closed.** A source outage is explicit as unavailable/stale;
   it never becomes an empty healthy result.
6. **No hidden execution path.** Shell, cloud, deploy, Git, device, and service
   actions are registered commands with input contracts and approval gates.
7. **Mac is an Apple validation station, not factory truth.** Server owns
   source/build/test/deploy records; Mac supplies Xcode signing/device receipts.

## Control-plane objects

| Object | Source of truth | Primary views |
|---|---|---|
| Identity, seat, approval, request | ARC SQLite ledger + seat leases | `identity`, `seat`, `approval`, `policy test` |
| Intent, plan, work, ticket, theory, handoff | ARC/Junior records | `overview`, `trace`, `why`, `evidence` |
| Build, PR, deploy, verification, rollback | GitHub/AWS adapters + receipts | `change preview`, runbook, trace |
| Infrastructure and capacity | Swarm/system/AWS adapters | `overview`, `impact`, `aws graph` |
| Incident and recovery | ARC incident ledger | `incident`, `trace`, `share` |
| App/watch projection | Factory share/event contract | `share overview`, `--jsonl --watch overview` |

## Operator entrypoints

```bash
arc-spine overview                 # current truth with source freshness
arc-spine palette <query>          # discover registered capability
arc-spine next                     # safe context-aware next actions
arc-spine do "..."                 # intent; reads execute only when unambiguous
arc-spine change preview <command> # authority/evidence/rollback before writes
arc-spine policy test <command>    # simulate without execution
arc-spine trace <id>               # cross-source chronological record
arc-spine why <id>; arc-spine evidence <id>
arc-spine --yes share overview     # immutable redacted app/watch packet
arc-spine incident open "..."      # durable incident lifecycle
```

`jr-spine` is Junior's constrained view of exactly this graph. A Pilot is a
bounded session plus live seat lease, never a separate untracked tool.

## Event and projection contract

Every result is `arc.result/v1`; factory aggregates are `arc.factory/v1`; share
packets are `arc.share/v1`; AWS topology is `arc.aws.graph/v1`. All contain
source, fetched time, permission, and live/cached/stale/unavailable state.
Consumers must render uncertainty—not invent a status.

The mobile/tablet/watch client receives compact share packets and event deltas;
it never receives direct infrastructure credentials or unredacted ledger data.

## Delivery and recovery

The approved delivery path is:

```text
intent → isolated server worktree → checks → PR → approved merge
→ existing GitHub/CodeBuild delivery path → verification → receipt → handoff
```

No legacy local deployment script is reintroduced. Rollback is a registered,
evidence-producing action under the applicable approval policy.

## Service rule

No new daemon is created merely to display a dashboard. A new service requires
a registered capability, ownership, health/readiness probe, resource budget,
data-retention policy, alerting, backup/recovery note, and a route through the
Factory OS ledger. Existing services are observed through adapters first.

## Readiness gates

Factory OS becomes the public default only after:

1. `arc-spine` and `jr-spine` read parity is verified.
2. Every active write adapter has approval, lock, receipt, and rollback policy.
3. App/watch projection consumes share/event contracts from server.
4. Server-first build/deploy continuity gates pass.
5. A documented rollback restores the prior CLI entrypoints and state remains
   readable.
