# ARC — Augmented Runtime Command & Control

**Make complex computational systems legible, governable and automatable.**

ARC is designed to be the persistent operational environment behind the conversation. Intelligence providers such as ChatGPT, Claude, Codex and local models are intended to participate in ARC without owning the lifetime of the work. Objectives, graph state, authority and verification evidence belong to ARC. Authorized deterministic operations should be able to continue after an AI client disconnects, while model-dependent operations require an available authorized model. A powered-off local host cannot execute; recovery requires durable checkpoints and a restarted runtime.

## Start here

- [Try seven portable persistent graph demonstrations](docs/PORTFOLIO-GRAPH-QUICKSTART.md) — fixture prototype, no credentials or live providers.
- [Explore the command architecture](docs/CLI-ARCHITECTURE.md).
- [Understand the Factory OS](docs/FACTORY-OS.md) and [Library of Alexandria](docs/LIBRARY-OF-ALEXANDRIA.md).
- [Review execution evidence and unresolved work](docs/RECONCILIATION.md).

Desktop packaging, general graph execution through the real dispatcher, production MCP, model switching, and remote access are not certified in this snapshot.

## Desktop and AI connections (fixture preview)

A reference desktop client now provides a chat-style interface, objective list, graph/evidence inspector, exact-plan approvals and a separately running local fixture gateway. Run `python -m arc_cli.portfolio_desktop` with Python and Tk installed. See the [desktop and MCP quickstart](docs/PORTFOLIO-DESKTOP.md) for setup, safety boundaries and remaining verification gates.

## The governed command spine
`arc` is the governed command spine for the box. `jr` is Junior's focused view over the
same registry, dispatcher, policy engine, transactional ledger, and provider graph. The
implementation follows the live-system [audit](docs/SYSTEM-AUDIT.md), frozen
[architecture](docs/CLI-ARCHITECTURE.md), and explicit [reconciliation ledger](docs/RECONCILIATION.md).

Current local coverage: 705 commands across 54 whole-box computational surface classes and
all 18 audited server subsystems: 611 operational (registry classification, not runtime certification), 50 experimental behind full policy gates,
and 44 explicitly planned. The live asset audit covers 66 managed Arc/Junior executables,
seven filesystem roots, two repositories with 22 package manifests, six endpoint profiles,
all systemd unit classes, and Docker/LXD/Podman/Kubernetes/libvirt/model-runtime objects.
Planned commands stay visible but fail closed rather than pretending to execute.

The live v3 Library includes a continuously scheduled, fail-closed acquisition worker.
See [Library of Alexandria](docs/LIBRARY-OF-ALEXANDRIA.md) for source registration, queueing,
quarantine, scanning, content-addressed storage, and user-systemd deployment contracts.
Smith, the existing independent Integrity Engine, now continuously inspects Library claims,
payloads, security subjects, sessions, and confrontation evidence for hallucination,
malware, spam/campaign behavior, and targeted agent injection.
The 19 governed live catalogs cover curated package payloads, models, datasets, source
releases, security advisories, standards, and official documentation. Mixed-license catalogs remain
assertion-only; licensed archives enter mandatory security audit. Quarantine is a persistent
host `noexec,nosuid,nodev` mount, and Captain verifies exporter drift through a digest-only
root-mediated fingerprint.

```bash
bin/arc context
bin/arc command list
bin/arc command show vm.destroy
bin/arc library status
bin/arc library coverage
bin/arc security posture
bin/arc decision replay DEC-...
bin/arc-index status
bin/arc coverage status
bin/arc surface audit
bin/arc surface list
bin/arc transfer status
bin/arc system inventory
bin/arc --dry-run vm destroy arctest1
bin/arc intent plan "list virtual machines"
bin/arc do "list virtual machines"
bin/arc toolchain status
bin/arc root list
bin/arc file search product "command registry" docs
bin/arc repo task list leadr
bin/arc --dry-run repo task check leadr package.json test
bin/arc endpoint list
bin/arc unit list socket
bin/arc image list
bin/arc volume list
bin/arc docker-network list
bin/arc service status junior-loop.service
bin/arc stack status observability
bin/arc network interfaces
bin/arc storage devices
bin/jr status
bin/jr findings list
bin/jr arc command list
```

Every invocation gets a canonical request hash, SQLite transaction record, policy result,
resource lock when applicable, and stable `arc.result/v1` envelope. JSONL is only a
best-effort export. Consequential actions need `--yes` or a bound approval; destructive
actions require a distinct, one-time bound approval.

The v3 Library adds bitemporal assertions, confidence decay, immutable environment and
artifact identities, capability resilience/maturity, replayable decisions, strategic
optionality, scoped security subjects, update/revocation propagation, entropy accounting,
and a 1 TB governed content budget. See
[Library of Alexandria](docs/LIBRARY-OF-ALEXANDRIA.md).

Issue a bounded pilot/copilot/worker session from local Command authority:

```bash
bin/arc --json identity session issue copilot:junior copilot 8
bin/arc --session 'SES-...secret...' identity show
bin/arc identity session revoke SES-...
```

The token is returned once and redacted from the durable result ledger. `ARC_ACTOR`,
`ARC_ROLE`, and `ARC_SEAT` are ignored unless `ARC_TRUST_ENV_IDENTITY=1`; that switch is
reserved for tests. Singleton seats are resolved from the live Arc seat leases.

Bound approval flow:

```bash
bin/arc --session "$REQUESTER_TOKEN" approval request vm.destroy arctest1
bin/arc --session "$APPROVER_TOKEN" approval approve APR-... "target and recovery reviewed"
bin/arc --session "$REQUESTER_TOKEN" --approval APR-... vm destroy arctest1
```

The approval is invalid if the requester, arguments, model, command contract, or registry
policy changes, and it cannot be reused.

Run tests:

```bash
python3 -m unittest discover -s tests -v
```

Whole-server coverage and the transfer sequence are documented in
[docs/SERVER-COVERAGE.md](docs/SERVER-COVERAGE.md) and the executable
[transfer runbook](docs/TRANSFER-RUNBOOK.md).

The canonical `/usr/local/bin/arc-spine` runs v3 through `/home/q/home-cloud/arc/bin/arc-v3`.
The frozen v2 rollback link is `/usr/local/bin/arc-spine.v2-rollback-20260715`; its 579-command
validation and the restored 705-command v3 validation are both part of the deployment receipt.
The public `jr` remains untouched until its independent parity and rollback gates pass.
