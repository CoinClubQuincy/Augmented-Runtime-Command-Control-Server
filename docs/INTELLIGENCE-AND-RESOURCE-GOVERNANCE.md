# ARC — Intelligence and Resource Governance

Status: **planned end-to-end capability; not a certification of deployed operation.**

## 1. Overarching objective

ARC is an independent, persistent, provider-neutral command-and-control runtime. Its purpose is to make institutions computationally legible: their information, tools, processes, authority, resources, external opportunities and outcomes can be discovered, connected, navigated and governed. ARC turns authorized information into evidence-grounded intelligence, then into bounded plans and verified outcomes. Intelligence models are replaceable interfaces and reasoning providers, not the owners of institutional state. Deterministic operations must work without a model wherever possible.

The same runtime should support different organizations, domains, providers and execution environments without importing a client's application or repository. A commercial opportunity-discovery workload is one demonstration of this general architecture, not ARC's sole purpose.

## 2. What an operational system delivers

1. **Discovery:** searchable, governed source and capability inventory; authorized incremental acquisition from independent providers and bulk datasets.
2. **Intelligence:** normalized entities, conservative identity resolution, provenance, explicit uncertainty, temporal validity, permissions and evidence-linked assertions. Distinguish organizations, establishments and people; do not infer unsupported facts.
3. **Opportunity matching:** connect an organization's documented capabilities and objectives to current external contracts, grants, supplier programs, certifications or other applicable opportunities. Retain eligibility, deadlines, official source, unknowns and supporting evidence. Do not imply a match is eligibility, an application is submission, or a submission is an award.
4. **Operational integration:** native data pipelines and registered capabilities; configurable workflows that can use deterministic logic or an authorized reasoning provider. Integrate with existing systems rather than requiring replacement of their CRM, cloud or model.
5. **Governed action:** plan, validate, confirm, execute and independently verify. Explicit scope and authority for consequential writes, submissions, communications, infrastructure changes and spending. Preserve idempotency, receipts, checkpoints and recovery paths.
6. **Continuity:** persistent queues, source checkpoints, deduplication, restart recovery, bounded concurrency, retry limits and fresh evidence. Approved deterministic work should be able to continue independently of the initiating client.
7. **Resource sustainability:** physical capacity and inodes, mount checks, peak temporary space, logical data budgets, concurrency, retention, provider limits and financial controls. Fail closed rather than degrade the host or silently incur expenses.
8. **Operational observability:** distinguish proposed, implemented, tested, deployed, executed and verified capabilities; report factual results and blockers instead of activity counts alone.

## 3. Storage and acquisition design

Existing ARC library budgets measure logical artifact and auxiliary usage; they are not physical filesystem admission. The proposed `arc_cli.storage_governance` module adds physical capacity and inode reporting, a bounded read-only census, and conservative admission. The acquisition integration checks the database state filesystem before polling, checks the configured vault and its quarantine/object storage before claiming and downloading a job, and preserves the existing logical budget checks. It reserves planning headroom for both a quarantined object and a promotion copy, plus state/WAL growth; paths sharing a device are evaluated against the combined projected write. The local acquisition lock serializes cooperating `run_one` workers sharing the same vault; it does not coordinate unrelated processes, all possible mounts, or separate vaults. The lock file is intentionally persistent and must not be removed while workers are active.

Defaults: warn at 70% effective utilization, restrict discretionary bulk work at 80%, deny the proposed acquisition at projected utilization of 85% or higher, and flag 90% as critical. Maintain at least 1 GiB of ordinary available space after a projected write and sufficient available inodes. The threshold is a conservative operational policy, not a reservation or an assertion that these values suffice for all workloads. Inspect root/state and data filesystems separately. The default HDD vault under `/mnt/hdd` requires that mount to exist; other deployments can set `ARC_LIBRARY_EXPECTED_MOUNT` explicitly. The deployed mount and device identity must also be independently verified before activation. Bind mounts, shared devices, external writers, network filesystems, snapshots and races require host-specific verification. State/WAL and catalog-poll allowances are estimates, not absolute write limits. A separate global resource admission mechanism remains planned for unrelated workers and independently mounted vaults.

A read-only census reports allocated bytes, top entries, errors and scan limits. It is not a safe-deletion manifest. Releasing ext4 reserved blocks increases ordinary available capacity without removing stored data. Do not present it as physical data recovery. No automated deletion, filesystem reservation changes, garbage collection, database compaction, volume removal or production service restart is authorized by this design. Preserve unique knowledge, uncommitted work, credentials, active state, signed evidence and recovery assets. Propose exact maintenance operations only after dependency and recovery checks; verify actual reclaimed capacity, health and integrity afterward.

## 4. Commercial intelligence workload (generic contract)

A private workload defines geography, sectors, company characteristics, outcome objectives, source permissions, scoring thresholds, cadence, CRM destination, retention, authorized costs and approvals. Core code must remain provider- and client-neutral. Use permitted bulk sources first, then prioritize expensive or scarce enrichment for the highest-value organizations. Maintain separate states for discovered, researched, qualified, contact-ready, opportunity-matched, CRM-ready, approved and externally synchronized entities. Track verified business contacts only where authorized; respect suppression and avoid unrelated personal data.

A qualified business has verified identity, relevant geographic presence, active operations, evidence-supported service alignment and permitted data use. An opportunity match additionally has a current authoritative record, relevant capability mapping and an explicit eligibility/unknowns assessment. An outreach-ready record requires an appropriate contact channel, individual relevance and all applicable permission/suppression checks. CRM synchronization must preview exact changes, deduplicate, protect existing data, enforce account and capacity checks, require scoped authorization and verify postconditions. No automatic messages or marketing enrollment.

Example workload targets (configurable, not measured capabilities or promises): 1,000 candidate research operations/day across authorized local and external sources; 100 distinct newly qualified organizations/day where sufficient eligible candidates exist; an initial 1,000 qualified organizations; deeper evidence-linked opportunity research for the top 25 in an initial 100-company cohort. Maintain a progressively larger inventory and a coverage ledger; transition to refresh after the accessible priority market is exhausted. Never manufacture throughput or equate requests, records, contacts, submitted applications, awards and revenue.

## 5. Provider, financial and data boundaries

Reuse native ARC registry, policy, state, acquisition, library evidence, integrity and verification components. Adapters declare pricing, reset rules, quota, authorized use, retention, export and source permissions; unavailable or uncertain permissions fail closed. Shared accounting must prevent parallel workers from exhausting free quotas or triggering paid fallback. Prefer local processing and geographically bounded datasets; do not create paid infrastructure, buy credits or bypass service limits. Workload-specific budgets, account IDs, credentials, client priorities, prospect data and CRM records must live in private scoped state, not public source control. Public examples and tests must be synthetic. Enforce organization isolation and no hardcoded client application dependency.

## 6. Implementation and acceptance roadmap

### A. Physical storage governance
- Read-only filesystem and census reporting, conservative write admission, mount and inode checks, combined temporary-copy headroom, acquisition integration and cooperative lock.
- Verify full ARC regression suite on a clean checkout, run a blocked-job transaction test with a real `LibraryStore`, verify idempotency and restart behavior, check deployment-specific mount identity and failure modes, and prove no download is made when admission is denied.
- Live acceptance: independent server measurements, approved cleanup receipt where needed, safe working headroom, unaffected services and database integrity. Demonstrate the real scheduled worker stops safely and resumes only when capacity returns. Keep a global storage-reservation facility and cross-workload monitoring as explicit further gates.

### B. Commercial foundations
- Recover and reconcile any unpublished work; verify provenance and commit unique implementations. Configurable scoring, evidence/permission gates, freshness and cautious identity matching.
- Persistent organization, establishment, opportunity, evidence and professional contact records; schema migrations; ambiguous-identity review; reproducible qualification and data retention enforcement.
- Verify real persistence, no duplicate canonical identities, no cross-organization data leaks and no invented assertions.

### C. Authorized data acquisition and matching
- Source registry, geographically bounded bulk ingestion, provider adapters, shared quotas, zero-cost/paid-fallback gates, checkpoints, bounded retry and durable results.
- Integrate external opportunity records and organization capability matching. Establish actual candidate discovery and qualification throughput, current official opportunity records, eligibility unknowns and evidence-linked results. Test provider failures, pricing changes and interruptions.

### D. CRM and downstream execution
- Independent reusable adapters, account entitlement checks, read-only reconciliation, exact import previews, protected field mapping, authorized idempotent writes and post-write verification. Preserve opt-out and relationship history.
- Prepare application workflows with human review and program-specific restrictions, separately approve consequential submissions. Prove real outcomes rather than claiming automation from a fixture.

### E. Recurrence, deployment and observability
- Register capabilities through ARC's native command and policy surfaces; integrate existing workers and scheduler; private configuration and scoped credentials; checkpoint, resume and deduplicate after restart.
- Verify deployed commit and service state, scheduler execution and daily receipts. Demonstrate independence from all client application repositories and databases. Prove that an initiating model/client can disconnect while an authorized deterministic job continues.
- Report actual costs, resource pressure, quota consumption, unique business counts, matching outcomes, CRM previews/writes, outstanding eligibility, submitted applications, awards and measured economic outcomes as distinct metrics. Compare baseline versus assisted discovery, qualification time and outcomes; do not publish unmeasured performance claims.

## 7. Definition of completion

Implementation complete means reviewed source, tests, migrations, documentation and policy wiring are integrated in the authoritative ARC repository. Deployment complete means the expected version is actually active on the independently verified target. Operational completion means authorized live sources, persistence, matching, CRM preview and recurrence have produced independently checked results; financial, storage, security and failure-path safeguards demonstrably hold. If an account, provider permission, resource condition or approval is missing, report the specific gate as blocked. A source commit, a passing unit test or a synthetic demonstration cannot satisfy live acceptance by itself.
