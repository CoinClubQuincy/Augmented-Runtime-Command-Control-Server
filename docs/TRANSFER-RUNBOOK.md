# Side-by-side transfer runbook

This runbook installs the unified spine without replacing the current `/usr/local/bin/jr`
or granting it exclusive write authority.

## Gate 0: authority and snapshot

The ARC process currently assigns the Executor seat to Claude. Command must explicitly
authorize another actor before that actor installs into the canonical Arc tree. Once
authorized:

```bash
/home/q/home-cloud/arc/bin/arc-seat acquire executor codex 1800
ARC_INSTALL_ACTOR=codex scripts/install-side-by-side.sh
```

The first invocation is dry-run. Review its dedicated-destination synchronization plan.

## Gate 1: side-by-side installation

```bash
ARC_INSTALL_ACTOR=codex scripts/install-side-by-side.sh --go
/usr/local/bin/arc-spine transfer status
/usr/local/bin/arc-spine coverage status
/usr/local/bin/arc-spine surface audit
```

This creates `/home/q/home-cloud/arc/spine` plus `arc-spine` and `jr-spine` entry points.
It does not alter `/usr/local/bin/jr` and does not create `/usr/local/bin/arc`.

## Gate 2: read parity

Compare both paths for these read-only families:

```bash
/usr/local/bin/arc-spine context
/usr/local/bin/arc-spine service list
/usr/local/bin/arc-spine timer list
/usr/local/bin/arc-spine stack list
/usr/local/bin/arc-spine swarm service list
/usr/local/bin/arc-spine container list
/usr/local/bin/arc-spine network interfaces
/usr/local/bin/arc-spine storage devices
/usr/local/bin/arc-spine vm list
/usr/local/bin/arc-spine fleet list
/usr/local/bin/jr-spine status
/usr/local/bin/jr-spine findings list
```

Record mismatches as findings. Do not switch an entry point until its read results match
the direct provider and its failure modes are explicit.

The surface audit must report `passed: true`, no unmapped classes, no inspect-unready classes,
and zero unclassified managed executables. This is the transfer coverage gate.

## Operational incident recorded during census

On 2026-07-12 at approximately 22:09 America/Phoenix, invoking Ubuntu's `/usr/sbin/lxc --help`
unexpectedly ran its auto-install bootstrap. It installed the `lxd`, `core24`, and `snapd` snaps,
adding the related units and mounts. No instance was created or initialized. The spine's `lxc status`
adapter now inspects paths without invoking that bootstrap; LXD is included as an installed surface.
Removal is intentionally not automatic because it is destructive and requires Command's decision.

## Gate 3: public read switch

After parity, create `/usr/local/bin/arc` pointing to the spine. Preserve the legacy Junior
script as `jr-legacy`, then place `jr` in front only after every documented legacy read alias
passes. The spine continues to call `/home/q/home-cloud/llm/jr.sh` internally, preventing
recursion.

## Gate 4: write migration

Migrate one namespace at a time. A namespace passes only when:

- role and live-seat tests pass;
- dry-run performs no target mutation;
- target/option injection is rejected;
- approval binding and one-time consumption pass;
- resource conflicts return exit 5;
- provider output is redacted durably;
- postconditions and evidence are independently verified;
- rollback is exercised.

Only then convert its direct public command into a compatibility shim.

## Rollback

During side-by-side operation, rollback is simply removal of `arc-spine` and `jr-spine`
symlinks; the existing public `jr` never moved. After the public read switch, restore the
saved legacy link/script and leave the deployed spine directory intact for evidence and
diagnosis. Never delete ledgers or approval state during rollback.

Release the seat and leave a dated handoff when the transfer turn ends:

```bash
/home/q/home-cloud/arc/bin/arc-seat release executor codex
```
