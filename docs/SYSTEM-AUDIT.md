# Arc + Junior whole-box audit

Snapshot: 2026-07-12 (America/Phoenix)  
Host: `bureauify-server`  
Purpose: implementation baseline for the unified `arc` and `jr` command spine.

This document records what is installed and live. It separates observed state from
doctrine, because the command line must expose drift rather than silently repeat it.
No CLI implementation existed in this workspace when this audit began.

## 1. Executive finding

The box is already a capable private software institution, but its control surface is
fragmented across flat shell commands, Python entry points, system services, product
scripts, and prose indexes. The missing piece is not another wrapper. It is a single,
typed command registry that describes every action, applies the same authority checks,
and produces the same evidence envelope regardless of whether the caller is a human,
pilot, copilot, worker, timer, phone, or future adapter.

The current system has three different partial registries:

- Arc advertises 44 flat tools in `arc/bin/tools.registry`.
- Junior advertises 28 orchestration capabilities in
  `junior/orchestrator/capabilities.json`.
- The host contains at least 124 operational Python/shell/command scripts, plus 11,507
  tracked product files and hundreds of product utilities.

None is a complete or sufficiently precise representation of the box. In particular,
safety is classified at whole-tool granularity even when one subcommand is read-only
and another is destructive.

## 2. Physical and operating substrate

| Area | Observed state |
|---|---|
| Host | Ubuntu 24.04, Linux 6.17, x86_64 |
| CPU | AMD Ryzen 7 5700U, 8 cores / 16 threads, AMD-V |
| Memory | 30 GiB RAM, 8 GiB swap; 32B model is installed but doctrine says it is not operationally safe |
| Fast storage | 476.9 GB NVMe, ext4 root |
| Cold storage | 1.8 TB ext4 HDD at `/mnt/hdd` |
| Secret vault | 20 GB LUKS loop device at `/mnt/vault` |
| Virtualization | `/dev/kvm`, QEMU 8.2, libvirt 10; one shut-down test VM `arctest1` |
| Containers | Docker 29.6 in single-manager Swarm; Podman also installed |
| Primary LAN | `192.168.0.192/24` on `enp4s0` |
| Private overlay | WireGuard `10.88.0.3/24`; peer active during audit |
| Tailnet | Tailscale service enabled, client currently logged out |

### Storage roles

```text
~/home-cloud/       canonical Arc/Junior/host source and doctrine
~/ops/              execution-facing symlinks into ~/home-cloud
/srv/home-cloud/    persistent ledgers, indexes, model data, runtime state
~/junior/           product clone, worktrees, artifacts, sessions, secrets
/mnt/hdd/           cold library, VM bases, backups, Wikipedia, vault files
/opt/home-cloud/    deployed platform configuration
```

Large observed data:

- Ollama models: 37 GB
- Wikipedia ZIM: 48 GB
- HDD knowledge: 48 GB
- HDD library: 60 GB
- Junior product clone: 3.7 GB
- Junior worktrees: 1.8 GB
- VM data: 4.3 GB
- HDD vault data: 21 GB

## 3. Live service topology

### Docker Swarm

The node is both leader and sole member. Five stacks expose 18 services over the
`home-cloud-edge` overlay.

| Stack | Services | Primary role |
|---|---|---|
| `home-cloud` | cloud-api, Ollama, Open WebUI, Portainer, Postgres 16, Redis 7, Uptime Kuma | application/control services |
| `observability` | Prometheus, Grafana, Loki, Promtail, cAdvisor, node-exporter | metrics and logs |
| `browsers` | Browserless Chromium, Selenium Chromium | browser automation and live inspection |
| `registry` | Docker Registry, MinIO | artifacts and S3-compatible objects |
| `traefik` | Traefik 3.1 | edge routing and TLS |

Host-only containers add KVM-backed Android, Kali, Kiwix, RomM, and MariaDB. These are
not governed by Swarm and therefore need distinct lifecycle commands.

### Host services

Important live services include Docker/containerd, libvirt, SSH, code-server, Mosquitto,
Postfix, node-exporter, auditd, fail2ban, CrowdSec, ClamAV, Tailscale, and `arc-beacon`.

Arc/Junior scheduled operation:

| Unit | Cadence / behavior |
|---|---|
| `arc-heartbeat.timer` | every minute |
| `junior-loop.timer` | about every 15 minutes plus randomized delay |
| `junior-dojo.timer` | every six hours |
| `arc-backup.timer` | daily at 03:30 |
| `bureauify-backup.timer` | daily at 03:30 |
| `arc-lifecycle.service` | boot/shutdown lifecycle record |
| `arc-beacon.service` | always-running fleet evidence endpoint |

The two backup timers fire at exactly the same time and do not share Junior's heavy-job
lock. This is a resource-collision risk on a CPU/storage-constrained host.

### Network boundary

UFW is active with default-deny inbound and routed traffic. SSH, APIs, Swarm ports,
code-server, Metro, beacon, MQTT, and metrics are allowlisted to LAN, WireGuard, and/or
tailnet ranges. The `DOCKER-USER` chain returns trusted private sources and drops other
traffic arriving on the physical LAN interface. Published services bind broadly, but the
host firewall supplies the intended private boundary.

Observed listeners include SSH 22, HTTP/S 80/443, MQTT 1883, Swarm 2377/4789/7946,
Browserless 3000, Grafana 3300, Selenium 4444/7900, registry 5000, Android 4723/5555/6080,
cloud API 8000, code-server 8443, beacon 8099, Traefik dashboard 8090, Portainer 9000,
MinIO 9002/9003, Prometheus 9090, node exporter 9100, and Ollama 11434.

## 4. Institutional model

### Permanent hierarchy

```text
L5 Command  — founder/human governance and strategy
L4 Captain  — portfolio coherence and resource allocation
L3 Pilot    — owns a persistent operating lane
L2 Copilot  — Junior; comprehends, proposes, audits, remembers
L1 Worker   — bounded, isolated execution of scoped work
L0 Tool     — deterministic capability
```

### Transitional role seats

| Seat | Cardinality | Current assignment | Responsibility |
|---|---:|---|---|
| Executor | 1 | Claude/pilot | execute plan and consequential work |
| Planner | 1 | Claude/pilot | turn intent, theory, tickets, audits, and work into plan |
| Theorist | 1 | Junior/copilot | own principles and design rationale |
| Worker | 1 | intermittent worker | execute one scoped work order in one worktree |
| Ticketer | unbounded | any authorized actor | file atomic findings |

Junior is intended to graduate into Planner/Executor after benchmark gates. The seat is
permanent; the model occupying it is not.

### Canonical artifact chain

```text
Intent
  -> Audit (AUD-NNNN; bounded investigation)
  -> Finding/Ticket (FND-NNNN; atomic problem)
  -> Work Order (WO-NNNN; 1..N findings + boundaries + checklist)
  -> Plan / Job Graph
  -> Execution
  -> Receipt(s) / Evidence
  -> Closure + memory + telemetry
```

All artifacts use severity P0 through P3. Workers claim scoped work, never raw tickets.
Closure of a finding requires an on-disk receipt.

## 5. Arc control plane

Arc currently provides 46 files in `arc/bin` and advertises 44 tool names. Major areas:

| Area | Existing verbs |
|---|---|
| Orientation | `station`, `brief`, `doctor`, `help`, `arc-index`, `arc-sitrep` |
| Roles | `arc-seat`, `take` |
| Work | `arc-intake`, `arc-next`, `arc-work`, `arc-audit`, `arc-close` |
| Continuity | `captain`, `arc-log`, `arc-lifecycle`, `arc-feedback` |
| Portfolio | `arc-msc`, `arc-expansion`, `arc-experience` |
| Product truth | `arc-data`, `arc-growth`, `arc-seo`, `arc-optimize`, `arc-tokens` |
| Infrastructure | `arc-backup`, `arc-vm`, `arc-pi`, `arc-fleet`, `arc-node-task`, `arc-reboot` |

Persistent Arc state lives primarily in append-only JSONL under `/srv/home-cloud/arc`:
captain log, journal, telemetry, work orders, audits, expansion, growth, tokens, fleet,
feedback, and managed-system contracts.

Only two Managed System Contracts exist (`arc-factory`, `leadr`), and many required
fields remain `(unset)`, including dependencies, capabilities, artifacts, and recovery
details. The MSC layer is a prototype rather than a full box inventory.

## 6. Junior control plane

Junior is a durable institution, not the Ollama model or `jr` wrapper. Its layers are:

| Layer | Implementation |
|---|---|
| Identity/doctrine | contracts under `junior/contracts` |
| Authority | out-of-corpus `authz-check.py` + `policy.json` |
| Capability routing | `orchestrator/capabilities.json`, `orchestrate.py` |
| Job graphs | `orchestrator/workflow.py` |
| Evidence | findings/runs/receipts ledger |
| Knowledge | sanitized corpus + SQLite FTS/vector retrieval |
| Product understanding | repo SQLite index + exact file/line trace |
| State | now/next/past/future kernel |
| Memory | consolidated declarative/procedural lessons |
| Improvement | dojo, code eval, orchestration eval, trend |
| Resource safety | single heavy-job flock, memory/disk floors |
| Continuous operation | mode-driven 15-minute loop + initiatives |
| Interfaces | terminal, board, phone/watch/AR/IoT/droid/robot adapter contracts |

Current mode is `operations`. Always-on initiatives are `seo-corpus`, `prod-health`,
`cost-watch`, `optimize`, `ingestion-health`, and `experience`. Dojo runs separately.

Junior's live model is `bureauify-coder` on Ollama. Installed engines are 7B, 14B,
32B Qwen coder variants, Llama 3.1 8B, and Nomic embeddings. Doctrine limits normal
operation to 7B/14B due to memory pressure.

### Junior authority

- The executable policy currently allows S0 only.
- S1 through S5 require progressively stronger target authorization and human control.
- Prohibited intents include deploy, merge, production change, credential harvesting,
  persistence, exfiltration, destructive exploitation, and third-party scanning.
- Ownership, administrative, contractual, technical, and legal permission are distinct.
- Reachability is never authorization.
- Physical actuation is separated behind an independent safety controller/e-stop.

### Orchestration reality

The capability registry declares 28 capabilities across knowledge, deploy, infra,
frontend, backend, testing, servers, security, and networking. The single-intent router
only truly dispatches `trace`; other read-only routes can be recorded as `completed`
without running their tool. The workflow executor assumes a relative tool is a Python
file, so registry entries such as `git`, `terraform plan`, and `docker ps` resolve as
missing files and are treated as successful no-ops. Consequential steps pause but have
no durable approve/resume protocol. This is a central gap the unified CLI must correct.

## 7. Product and cloud plane

The operated product is `leadr`/Bureauify, a large monorepo:

- 11,507 tracked files
- 3,225 Python files
- 4,176 TypeScript/JavaScript files
- 376 shell scripts
- 134 CloudFormation/template YAML files
- 21 `package.json` manifests
- 37 `requirements.txt` manifests
- React/Vite/Tailwind SPA, Next.js landing/docs/status surfaces, Expo/React Native apps
- Python Lambda backend, API Gateway, CloudFront, S3, DynamoDB, OpenSearch, Cognito,
  EventBridge, SQS/DLQs, Bedrock, CloudWatch, CodeBuild, and GitHub Actions

`arc-data` bridges live AWS CloudWatch/resources/cost and Google GA4/GSC through vaulted
AWS credentials and workload identity federation. Product deployment is separately
governed by repository locks, verification debt, guarded S3 sync, and doctrine files.

## 8. Installed developer and operator frameworks

Observed host runtimes/toolchains include Python 3.12 + uv, Node 22, npm, pnpm, Yarn,
Bun, Deno, Rust, Go, Java 21, Ruby, PHP, .NET 8, GCC/G++, CMake, Ninja, Clang/LLDB/GDB,
AWS CLI/SAM/CDK, Terraform/Terragrunt/TFLint, kubectl/Helm/eksctl, LocalStack, PostgreSQL,
Redis, SQLite, MySQL clients, Git/Git LFS/GitHub CLI, Ansible, Docker/Podman, libvirt/QEMU,
Restic, Playwright, Ruff, Black, Mypy, Poetry, Trivy, Grype, Gitleaks, Semgrep, cfn-lint,
cfn-nag, Syft, Cosign, Claude Code, Codex, and Ollama.

Notable observed drift:

- Host Python is 3.12.3; root product `pyproject.toml` requires `>=3.11,<3.12`.
- Installed global pnpm is 11.11; root product manifest pins pnpm 8.15.
- `pytest` and `jupyter` are not global commands, though project environments may supply them.
- Packer is documented by implication in some infrastructure workflows but not installed.
- Tailscale is documented as an access path but is logged out.

## 9. Fleet, VM, browser, and mobile planes

- Two Linux edge nodes are enrolled and authorized at WireGuard addresses `10.88.0.5`
  and `10.88.0.6`.
- The beacon store contains evidence from `arctest1`, but its source IP did not map to an
  enrolled fleet device; identity is therefore `null`.
- Fleet publishing is dry-run by default and validates mobile code before publication.
- Linux fleet publishing uses `rsync --delete` and remote restart after `--go`.
- `arc-node-task` signs and pushes an arbitrary script to an arbitrary IP; it does not
  consult the fleet registry or common authorization policy.
- Android container has `/dev/kvm` but has historically hung during boot.
- Browserless and Selenium are available as networked test farms.
- Native iOS compilation is unavailable on Linux; cloud EAS or a Mac is required.

## 10. Security and continuity

Observed controls: UFW, Docker-user firewall, auditd, fail2ban, CrowdSec, ClamAV,
chkrootkit/rkhunter/Lynis timers, key-only SSH, root login disabled, TPM-sealed secret
store, logged passwordless sudo, LUKS vault, SMART monitoring, Restic backups, and a
reboot lifecycle ledger.

The Arc Restic repository contains two snapshots at audit time. Arc backup includes
canonical code, Arc/Junior ledgers, WireGuard, sealed-secret files, VM keys, and an
ephemeral encrypted export of secret values. Restore has not been exercised by this
audit. The repository resides on the same physical box/HDD, so it is not full disaster
recovery.

## 11. Audit findings that constrain CLI design

### Critical design findings

1. **No root command exists.** Users must know flat executable names before discovery.
2. **Registries are incomplete and divergent.** Arc, Junior, docs, PATH, and live services
   disagree on the total capability surface.
3. **Safety is too coarse.** `arc-vm list` and `arc-vm destroy` share one tool-level tier;
   the same problem exists for backups, fleet, MSC, expansion, audit, and work.
4. **Role assertions are not role enforcement.** Several tools accept `--actor pilot`,
   hardcode an actor, or merely print a missing-seat note. `arc-work scope/approve`,
   `captain log`, audit authorship, and direct reboot are not consistently seat-gated.
5. **Junior execution is partly simulated.** Missing/unexecuted tools can be recorded as
   completed; there is no general provider adapter or approval-resume state machine.
6. **No universal evidence envelope exists.** Output formats, event logs, receipts,
   correlation IDs, exit codes, timestamps, and dry-run semantics vary by tool.

### Reliability and integrity findings

7. JSONL IDs are generally computed by scan-then-append without a common lock, allowing
   races between continuous loops and operators.
8. Work completion does not require claimed state, correct worker ownership, completed
   checklist, or verified evidence before receipts are issued.
9. Audit link/note/close operations do not validate referenced IDs or require receipts.
10. Seat release without a holder can release another actor; seat state is not part of a
    shared identity/session object.
11. Managed System Contracts accept arbitrary fields, update non-atomically, and are mostly
    incomplete.
12. Backup jobs collide at 03:30 and bypass the heavy-work governor.
13. Documentation describes both old J0/J1 limitations and deployed JO functionality.
14. Static health text in MSC files can disagree with live mode and probes.

### Security-boundary findings

15. Direct legacy binaries can bypass any new root dispatcher unless enforcement moves
    into shared libraries/backends or legacy paths become compatibility shims.
16. `arc-node-task` permits arbitrary IP targets outside the fleet registry.
17. Linux fleet publish constructs a shell command and includes destructive remote sync.
18. Host reboot accepts asserted pilot identity and may proceed with no held executor seat.
19. S0 doctrine says "knowledge only / no command execution," while live S0 workflows run
    read-only tools and live AWS queries. The authority vocabulary needs reconciliation.
20. Secrets are correctly vaulted, but any global `--json`/debug/trace mode must redact
    environment, command arguments, stdout, and logs by default.

## 12. Required outcome

The unified CLI must be the only normalized command contract, not the only executable
file. It must inventory every provider, expose all actions through a stable noun/verb
grammar, and enforce the same identity, seat, authority, approval, lock, resource,
evidence, redaction, and rollback policy at the dispatch boundary. `arc` and `jr` must be
two views of one registry: Arc sees and governs the whole box; Junior sees the same graph
but can execute only the subset allowed by its current authority and role.

