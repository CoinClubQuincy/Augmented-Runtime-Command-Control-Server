# ARC Library of Alexandria

Status: `arc.registry/v3` controlling architecture, implemented behind the existing ARC
dispatcher. The v2 freeze is in `baselines/arc-registry-v2-freeze.json`.

## Controlling model

```text
Objective → Operation → Capability → Interface → Recipe → Implementation → Version → Artifact
```

ARC acquires broadly, distrusts continuously, executes narrowly, preserves history,
optimizes optionality, and orients the human. External observations—including official,
signed, popular, or model-produced material—enter only through `assertion observe`.
Current projections can change; assertions and event history cannot be updated or deleted.

The Library is six integrated layers:

1. Institutional memory: bitemporal assertions and signed, hash-chained events.
2. Capability graph: objectives and outcomes independent of providers.
3. Implementation reserve: implementations, versions, artifacts, people, and services.
4. Governed execution: the existing ARC policy, seat, approval, lock, and receipt gates plus
   Library idempotency, expected revision, scoped locks, fencing tokens, and atomic receipts.
5. Learning: append-only outcomes; past decisions are never rewritten.
6. Orientation: signed decision traces support replay and compare modes.

`events` and `assertions` are immutable canonical records. `entities`, security state, and
indexes are rebuildable materializations. Readers accept v3 and the two previous registry
schemas. Unknown, unknowable, contradictory, insufficient evidence, and investigation
required are valid results.

## Mutation contract

Every Library mutation requires an idempotency key. The dispatcher supplies the outer ARC
request hash and governance envelope; the Library supplies an additional expected revision,
scope lock, fencing token, intent event, atomic projection update, compensation boundary,
and signed receipt.

```bash
arc library entity put objective OBJ-example '{"title":"Reproducible build"}' \
  --idempotency objective-example --expected-revision 0

arc assertion observe ASR-example \
  '{"subject_id":"OBJ-example","predicate":"available","value":true,
    "source_id":"upstream","source_type":"repository","acquisition_method":"API",
    "evidence":[],"base_confidence":0.7,"volatility":"release"}' \
  --idempotency assertion-example --expected-revision 1
```

An idempotency replay returns the original receipt. Reusing a key for a different request or
writing against a stale revision fails. Historical reads filter independently by valid time
and transaction time, so late/backdated evidence never changes what ARC knew earlier.

## Confidence and selection

Current applicability uses `base confidence × 2^(-age / half-life)`. Half-lives are 1 day
for live status, 30 for releases/endpoints, 90 for compatibility and benchmarks, 180 for
maintainers/licenses/behavior, and 365 for standards/guidance. Decision traces capture the
effective values used at decision time.

Resolution applies policy, authority, security, qualification, and environment gates before
ranking. Strategic optionality is 20% of the default ranking; the trace keeps every candidate,
exclusion class, dependency concentration, weights, registry fingerprint, and rejection
reason. `decision replay` uses the captured trace; `decision compare` explains current drift.

## Security and updates

`security intake` creates a digest-scoped security subject in `awaiting_audit` and queues it.
Subject identity includes artifact, dependency closure, provenance, adapter, recipe,
environment, and profile. A new digest or update is always a new subject and never inherits
qualification.

Tier evidence progresses through metadata, static inspection, rootless sandbox observation,
adversarial testing, and production observation. Blocking findings quarantine. Ready, active,
and native promotions require explicit authority, rollback, and health-check evidence; native
also requires founder/designated authority. Revocation walks the exact reverse dependency
closure and preserves all historical receipts.

Nightly review may inspect, degrade, quarantine, and generate work. It reports zero promotions,
executions, deletions, and authority grants. Storage cleanup commands also create work orders;
they never silently delete canonical records.

## Storage and indexes

The budget is exactly 1,000,000,000,000 bytes: source 250 GB, OCI/rootfs 220 GB, packages/SDKs
150 GB, knowledge 100 GB, runtimes 80 GB, fixtures 60 GB, domain assets 60 GB, indexes 30 GB,
and qualification reserve 50 GB. ARC warns at 85%, stops automatic acquisition at 90%, and
requires explicit authority above 95%.

`arc-index` reads `arc.registry/v3` and the Library database directly. It is a read-only,
rebuildable projection and cannot become a competing source of truth:

```bash
arc-index status
arc-index registry "security intake"
arc-index library capability "offline"
```

Runtime paths remain `/home/q/home-cloud/arc` for code and `/srv/home-cloud/arc` for mutable
state. The content vault remains `/mnt/hdd/arc-library`; quarantine and vault mount controls
must be provisioned by the host deployment layer before payload acquisition is enabled.

## Continuous acquisition

The v3 acquisition worker is queue-driven and fail-closed. A source registration fixes the
exact HTTPS host allowlist, asserted authority and license, storage category, object ceiling,
and restricted-content policy. A queued object is resolved only to public IP addresses,
downloaded with redirect and byte limits into quarantine, SHA-256 identified, scanned, and
then either atomically placed in `objects/sha256/aa/bb/<digest>` or retained inert for deeper
executable audit. Retrieval claims are immutable assertions with signed receipts. Restricted
sources remain metadata-only, and automatic acquisition stops at 90% of the 1 TB budget.

```bash
arc library source register SRC-example \
  '{"name":"Example","source_type":"publisher","authority":"publisher",\
    "allowed_hosts":["downloads.example.org"],"license":"CC-BY-4.0",\
    "category":"knowledge","max_object_bytes":100000000}' \
  --idempotency source-example

arc library acquisition enqueue ACQ-example SRC-example \
  '{"url":"https://downloads.example.org/object.txt","max_bytes":100000000}' \
  --idempotency queue-example
arc library acquisition status
```

`arc-library-acquire.timer` drains up to four objects every ten minutes. The service starts
no content-serving daemon and never promotes executable content. Source-specific cadence keeps
large catalogs bounded. The canonical `/usr/local/bin/arc-spine` dispatcher is v3; the frozen
v2 rollback link remains available for an atomic recovery.

### Smith security coordination

Smith is ARC's pre-existing independent Integrity Engine. It is the primary security agent
and reporter for injected data. Deterministic preflight runs before vault placement and checks
active content, deceptive extensions, Unicode direction controls, prompt/tool injection,
credential targeting, authority spoofing, attempts to disable Smith, and data exfiltration.
High or critical signals terminate eligibility and retain the exact object in quarantine;
benign and informational content receives a receipt but remains an untrusted assertion.

An independent five-minute `arc-integrity.timer` also reconciles the assertion graph, CAS
digests, acquisition receipts, security subjects, session/confrontation evidence, and forensic
telemetry. Smith files evidence and coordinates through Captain. Captain assigns bounded
workers for quarantine, revocation, or exact process/session termination, and Smith verifies
the postcondition. Smith cannot promote, self-close, erase evidence, attack a person, or hack
back. Suspected hostile identity remains an evidence-backed suspicion until corroborated.

Allowlisted RSS/Atom sources may be polled continuously. Every feed is byte-bounded, rejects
DTD/entity declarations, becomes an immutable assertion, and sends each discovery through
Smith before queueing. The RFC Editor adapter converts its official recent-publication feed
to exact plain-text RFC objects without following arbitrary feed links.

### Governed broad catalogs and host boundary

`arc library catalogs seed` installs the governed baseline catalog set: PyPI release metadata,
Hugging Face model and dataset metadata, uv release source snapshots, NVD modified CVEs, CISA
Known Exploited Vulnerabilities, and Python documentation. Mixed-license catalogs are
`metadata_only`: each discovery becomes an assertion but no payload is copied. Clearly licensed
or public-domain objects use digest-aware acquisition. Source and documentation archives are
always staged for security audit and never inherit readiness. Each catalog has its own bounded
poll interval, so large immutable objects are not fetched every ten minutes.

The host bind-mounts `/mnt/hdd/arc-library/quarantine` onto itself with
`noexec,nosuid,nodev`; the canonical fstab fragment is in
`systemd/arc-library-quarantine.fstab`. Captain checks the root-only exporter environment through
a digest-only fingerprint generated by `arc-exporter-env-fingerprint.service`; the secret file is
never made readable to Smith or Library workers.
