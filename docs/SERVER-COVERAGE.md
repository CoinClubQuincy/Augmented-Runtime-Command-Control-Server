# Whole-server CLI coverage and transfer plan

## Universality rule

The CLI is the unifying control plane for every manageable object in the box, whether or
not that object originated in Arc. A capability is considered covered only when it is:

1. discoverable through the registry;
2. assigned an effect, role, seat, maturity, and evidence contract;
3. reachable through a fixed provider or explicitly marked planned;
4. represented in `arc surface audit` with an available inspect route;
5. unable to fall through to arbitrary shell execution.

The live audit additionally discovers every executable under the managed Arc and Junior roots.
Each exact file must resolve to a registered provider route or an explicit compatibility/internal
classification. A new executable therefore makes the audit fail until it is incorporated.

This does not mean one command per file or process instance. Generic governed families
cover dynamic objects: `service`, `timer`, `stack`, `swarm service`, `container`, `vm`,
`fleet`, `network`, `storage`, `database`, and similar namespaces.

## Current registry snapshot

| Maturity | Count | Meaning |
|---|---:|---|
| Operational | 225 | Fixed provider exists and is included in doctor checks. |
| Experimental | 56 | Provider exists, but write parity/evidence hardening is incomplete. Full policy gates still apply. |
| Planned | 55 | Command and governance contract exists; execution fails closed until its adapter is safe. |
| Total | 336 | Shared immutable command identities across `arc` and `jr`. |

The live census currently covers 56 surface classes and 83 managed executables; two unrelated legacy
executables remain explicitly visible as unclassified, so the zero-unclassified criterion is not yet met.
Its discovered inventory includes 319 service units, 44 timers, 40 sockets, 6 paths, 15 mounts,
1 automount, 87 targets, 5 Docker stacks, 18 Swarm services, 29 containers, 27 images,
14 volumes, 6 networks, 2 repositories, and 22 package manifests. Counts are observations,
not constants; `arc surface audit` is authoritative and must be rerun after box changes.

All 19 audited subsystems have an operational discovery/status surface:

| Subsystem | Primary surfaces |
|---|---|
| Governance and work | identity, sessions, seats, approvals, findings, work, audits, MSC, feedback |
| Company | unified identity, manifold objects/edges, automation classes, lifecycles, projections, bounded growth |
| Junior | ask, trace, corpus, memory, dojo, loop, governor, orchestration |
| Product | repository, AWS/GA4/GSC, growth, SEO, cost, expansion, experience |
| Host | inventory, lifecycle, systemd services, timers, journal, dependencies |
| Containers | Swarm stacks/services and host containers |
| Compute | libvirt VMs, images, addressing, snapshots, lifecycle |
| Fleet | enrollment, Pi images, publication, tasks, beacons, retirement |
| Network | links, addresses, routes, listeners, DNS, firewall, probes, VPN |
| Storage | block devices, filesystems, mounts, capacity, SMART discovery |
| Continuity | backup statistics, snapshots, runs, verification, restore, prune |
| Security | encryption, controls, scans, quarantine, vault, key lifecycle |
| Observability | Prometheus, Grafana, Loki, Promtail, cAdvisor, exporters |
| Database | Postgres, Redis, MariaDB, SQLite, DynamoDB, OpenSearch |
| Edge | Traefik, Docker Registry, MinIO, routing, TLS |
| Messaging | Mosquitto, Postfix, mail queue, typed MQTT operations |
| Browser | Browserless, Selenium, sessions, tests, views |
| Mobile | Android, emulator, Appium, Metro, testing, publishing |
| Library | Kiwix, Wikipedia, Gutenberg/RomM collections and lifecycle |

The live sources of truth are `arc surface audit` (asset/class coverage) and `arc coverage status`
(legacy subsystem rollup); this table is a human snapshot.

## Bounded universality

No honest CLI can enumerate every future syscall or arbitrary script while remaining a governed
control plane. This spine is universal over the declared box census: installed runtime families,
managed executable roots, repositories/tasks, registered filesystem roots, endpoints, services,
data planes, and governance stores. Adding a new root/provider/runtime requires adding its census
rule and typed routes; otherwise the zero-unclassified gate fails. Raw shell, raw SQL, secret value
retrieval, and unregistered remote execution remain deliberate exclusions rather than hidden bypasses.

## Deliberate exclusions

The universal CLI does not expose an unrestricted `shell`, raw container `exec`, arbitrary
SQL, arbitrary VM SSH commands, secrets in argv, unchecked filesystem formatting, or an
untyped network/fleet task. Those would let callers bypass the nervous system from inside
the nervous system. Each becomes available only as a named operation profile with typed
inputs, bounded targets, authority, timeout, evidence, and rollback behavior.

## Transfer sequence

The safest transfer is progressive, not a big-bang replacement and not endless local-only
expansion:

1. **Side-by-side read front** — install `arc-spine` and `jr-spine`; keep legacy `jr` and
   direct writers unchanged. Exercise context, coverage, inventory, status, logs, and doctor.
2. **Read parity** — compare CLI results with direct systemd, Docker, libvirt, Arc, Junior,
   and storage reads. Resolve mismatches before changing aliases.
3. **Public read switch** — make `arc` public and place the new `jr` in front, with the old
   Junior script retained as its internal provider and rollback target.
4. **Write migration by namespace** — migrate one family at a time: institutional ledgers,
   Junior jobs, services/timers, containers, VMs, fleet, storage/backup, then product deploys.
5. **Compatibility shims** — legacy public commands call immutable registry IDs; direct
   providers become internal/debug-only paths.
6. **Exclusive front** — only after experimental and planned counts reach zero, receipts and
   rollback pass, and `arc transfer status` reports exclusive-write readiness.

This sequence lets expansion continue after installation while preventing two competing
write authorities from silently diverging.
