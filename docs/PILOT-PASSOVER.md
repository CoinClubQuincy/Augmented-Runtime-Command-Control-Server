# Pilot passover — Arc/Junior command spine

Date: 2026-07-12 America/Phoenix

## 2026-07-13 — AWS resource graph and governed read coverage added

- Added `arc-aws`, a fixed read-only adapter, and 29 governed `aws …` spine
  routes. The graph covers identity, tagged inventory, CloudFormation, API
  Gateway v1/v2, Lambda, CloudWatch/log groups, SQS, EventBridge, ECS,
  CodeBuild, CodePipeline, DynamoDB, S3, ECR, Step Functions, OpenSearch,
  CloudFront, WAF, Route 53, Cognito, IAM metadata, Secrets metadata, VPC
  network inventory, and AWS Health. There is no arbitrary AWS passthrough and
  no AWS mutation route.
- `arc-aws graph` returns per-surface availability/errors instead of claiming a
  complete graph when IAM denies a read. Registry and safety suite: **25/25
  passing**.
- **Live blocker:** the TPM-backed `bureauify-secrets get aws-*` path is
  intermittently hanging, so AWS identity and graph reads may return a timed-out
  unavailable surface. The adapter bounds each call at 20 seconds; clear hung
  `aws-vault-creds`/`bureauify-secrets get aws-*` helpers before retrying. Fix
  the TPM credential incident (the host already reports reboot required) before
  declaring live AWS coverage green.

## 2026-07-13 — CLI output contract and secure bounded sessions repaired

- The CLI's intended JSON contract is **payload-first**: `--json` emits only
  `data`; `--json --verbose` emits the complete governed `arc.result/v1`
  envelope. The tests now cover both contracts rather than treating the
  payload-first output as a regression.
- `identity session issue` no longer prints a session credential. It writes a
  0600 owner-only file under `$ARC_SESSION_DIR`, `$XDG_RUNTIME_DIR`, or
  `~/.local/state/arc/sessions` and returns only `credential_file`. Consume it
  with `--session-file <path>`; delete the file after revocation. Direct
  `--session` remains supported for compatibility but should not be used from
  an interactive shell because it leaks into shell history/process arguments.
- Full suite: **23/23 passing** (`python3 -m unittest -v tests/test_cli.py`).
  Dated rollback copies of `arc_cli/cli.py` and `tests/test_cli.py` were kept
  next to their live sources as `*.rollback-20260713-0558`.

The whole-box surface phase is complete and installed side-by-side. The deployed fronts are:

- `/usr/local/bin/arc-spine`
- `/usr/local/bin/jr-spine`
- source/deployment: `/home/q/home-cloud/arc/spine`

The existing public `/usr/local/bin/jr` was not replaced. There is no public `arc` switch yet.

## Proven state

- Registry v2 valid: 336 commands, no registry errors.
- 54/54 declared computational surface classes mapped.
- Every class has an available inspection route.
- 66/66 managed Arc/Junior executables routed or explicitly classified; zero unclassified.
- 22/22 tests pass.
- Exact read parity passed for service, timer, Docker stack, Swarm service, container, VM, fleet,
  and Junior status providers.
- Installer runs `system doctor`, legacy subsystem coverage, and the zero-unclassified surface gate.
- Canonical constitution, role doctrines, and Arc/Junior initializers are CLI-first.

This proves whole-box census, classification, discovery, and inspection coverage. It does not claim
exclusive write parity: 55 high-risk or provider-incomplete operations remain visible and fail closed.
Do not switch public entrypoints or bypass those gates merely to reduce that count.

## Pilot entry sequence

```bash
cd /home/q/home-cloud
/usr/local/bin/arc-spine context
/usr/local/bin/arc-spine surface audit
/usr/local/bin/arc-spine system doctor
/usr/local/bin/arc-spine transfer status
/usr/local/bin/arc-spine command list
/usr/local/bin/arc-spine captain brief
```

Require `surface audit` to report `passed: true`, no unmapped/inspect-unready classes, and
`unclassified_count: 0`. If the box changed and it fails, incorporate the new asset before acting.

Use a bounded pilot session issued by local Command authority; do not assert `ARC_ROLE` manually.
Then acquire the seats through the spine:

```bash
/usr/local/bin/arc-spine --session "$ARC_SESSION_TOKEN" identity show
/usr/local/bin/arc-spine --session "$ARC_SESSION_TOKEN" seat acquire executor 7200
/usr/local/bin/arc-spine --session "$ARC_SESSION_TOKEN" seat acquire planner 7200
/usr/local/bin/arc-spine --session "$ARC_SESSION_TOKEN" work intake
```

## Transfer work to execute

1. Run the complete read-parity matrix in `arc/spine/docs/TRANSFER-RUNBOOK.md` and record any
   environment-specific mismatch as a finding.
2. Keep `arc-spine`/`jr-spine` side-by-side while migrating one write namespace at a time.
3. For each namespace, prove role/seat enforcement, no-op dry-run, target validation, bound approval,
   lock conflicts, durable redaction, independent postconditions, evidence, and rollback.
4. Convert a planned route only when its adapter genuinely executes under those constraints.
5. Switch public `arc`, then public `jr`, only after read alias parity and a tested rollback link.
6. Do not declare exclusive-front completion while `arc-spine transfer status` reports false.

## Recorded operational incident

During census, Ubuntu's `/usr/sbin/lxc --help` unexpectedly executed its auto-install bootstrap and
installed the `lxd`, `core24`, and `snapd` snaps. No LXD instance was created or initialized. LXD is
now included in the surface registry, and `lxc status` never invokes the bootstrap wrapper. Command
must decide explicitly whether to retain or remove those snaps; no automatic rollback was attempted.

## Governing rule

Search `arc-spine command search <intent>` before a provider call. Missing capability is a finding
and typed registry extension. Direct provider access is diagnostic/break-glass only; arbitrary shell,
raw SQL, secret retrieval, and unregistered remote execution are not acceptable nervous-system
bypasses.
## 2026-07-13 — Factory observability and bounded AWS reads

The side-by-side governed spine now includes source-backed factory commands:

```text
arc-spine overview
arc-spine trace <id>
arc-spine why <id>
arc-spine evidence <id>
arc-spine search "text"
arc-spine impact <resource>
arc-spine change preview <registered-command> [args...]
arc-spine incident {open|status|note|mitigate|close|list}
```

All factory responses include `arc.factory/v1` source/freshness provenance. The
outer governed envelope exposes its own `trust` record with `--verbose`; use
`--jsonl` for one JSON payload per line (including `--watch`). Incidents are
durable in the existing ARC SQLite ledger and now join the universal trace,
why, and evidence surfaces.

AWS topology is normalized by `arc-aws graph` into nodes, tag-evidenced edges,
and a freshness-stamped snapshot at `/srv/home-cloud/arc/aws-topology.json`.
The snapshot is intentionally absent/stale until a graph refresh succeeds;
`overview` must report that state rather than claiming AWS is healthy.

The TPM-backed `aws-vault-creds` broker is now bounded (12 seconds) and
serialized. The graph collector is single-flight and serializes provider calls
by default; concurrent refreshes fail fast rather than accumulating hung secret
reads. A direct identity read was verified after this change. Do not increase
`ARC_AWS_MAX_WORKERS` unless the credential provider is redesigned for safe
parallel access.
