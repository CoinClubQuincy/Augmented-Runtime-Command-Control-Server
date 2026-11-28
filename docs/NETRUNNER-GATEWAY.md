# NetRunner gateway v1 — Arc-owned adapter

The mobile application remains independent. This opt-in gateway exposes eight fixed read-only Arc capabilities: system.status, system.inventory, storage.status, service.list, vm.list, container.list, toolchain.status, security.status. GET /v1/capabilities advertises the static candidate allowlist; each actual observation independently checks the live Arc registry and dispatches through the bounded Arc session. Discovery is not an authorization grant. GET /v1/observe/<id> executes one observation; GET /v1/status remains a compatibility alias.

The adapter requires a canonical arc.result/v1 success envelope with matching command ID and request ID. It requests verbose JSON, because plain JSON output can omit the execution receipt. Unsupported commands, POST requests and failed observations do not execute arbitrary shell text. No remote mutation, arbitrary target, exploitation, or unrestricted terminal is exposed. No security-assessment job execution or streaming is implemented.

Run only after independent review, from the repository root with the gateway module and owner-only token and session files. Use a dedicated, short-lived, least-privileged non-production Arc identity. The Python server binds 127.0.0.1:8765 only; no listener, daemon, timer, firewall or deployment changes are made by this branch.

Place the loopback service behind an owner-configured HTTPS reverse proxy restricted to authorized clients on the private LAN or tailnet. Use a certificate trusted by the iPhone, enforce ACLs, disable public ingress, rate-limit requests, and prevent credential/response logging. Verify direct LAN access with WAN disconnected. The phone holds a distinct bearer credential in Keychain, never the Arc session token. Rotate credentials independently.

## Evidence and acceptance

The 8 routing reference tests and 8 HTTP gateway tests passed in an isolated Linux environment on files with Git blob hashes matching the branch. The HTTP tests use a mocked Arc executor; they do not certify real registry dispatch, actual authorization or the live Arc server. The Swift client's routing implementation is independent of the Python reference policy.

Before activation: run full Arc CI, verify all eight command effects and roles against the deployed registry, inspect actual ledger receipts and redactions, test invalid/revoked session behavior, verify endpoint authentication and isolated LAN/Tailscale paths, apply proxy resource/rate limits and check that existing workloads are unaffected. Do not claim full integration until the physical device and production-independent acceptance tests pass.


## Optional durable observation queue

The gateway accepts an optional private jobs directory via its `--jobs-directory` option. Without this option, the existing synchronous interface and POST rejection remain unchanged. With it, authenticated clients can submit one allowlisted observation with a UUID, retrieve a persisted state/result by UUID, or request cancellation while queued. UUIDs are bound to capability IDs and duplicate submissions do not re-run the same job. One worker executes at a time, the active queue and retention are bounded, and restart marks orphaned jobs interrupted rather than replaying them. The database contains infrastructure observations and must remain private. Do not share a database across gateway instances; this version is single-process and single-principal.

Run `python3 -m netrunner_gateway.check` locally on Arc to check the registry contracts and run the NetRunner test suites. Add `--full-arc-suite` only after reviewing the existing test environment. Five new observation-job tests have been authored; their execution is delegated to the owner's computer. No live service or production change was made. HTTPS reverse proxy, session issuance, device pairing and actual runtime certification remain local deployment tasks.

## Job dashboard support

Authenticated GET /v1/jobs returns up to 50 recent job metadata rows when the optional queue is enabled. Individual job results still require the job ID. The client can poll this endpoint in the foreground; this is not streaming telemetry or arbitrary command execution. A sixth job lifecycle test covers metadata-only listing. New changes require the owner's local test and registry checks; no deployment has occurred.

## Durable lifecycle event feed

When the optional jobs database is enabled, GET /v1/events/<nonnegative decimal cursor> returns authenticated bounded job state metadata. SQLite triggers record insert and state transitions atomically with job changes; no command output or credentials enter the feed. The server retains 512 events, returns at most 64 per response, provides a persistent feed UUID, a reset flag for invalidated cursors, and a next cursor. This is incremental polling, not raw process output streaming. NetRunner detects feed changes and resets its foreground view. New unit/HTTP protocol tests are authored and require local execution. Arc does not advertise itself automatically: an owner-configured LAN DNS-SD advertisement for _netrunner-arc._tcp may announce the trusted TLS proxy, but discovery never constitutes pairing or authentication.

## Expanded observation catalog and source contract

The gateway now advertises twelve fixed observations, adding backup.status, storage.mounts, storage.devices and package.list. Each new ID was checked against the committed registry for exact path, operational maturity, observe effect and absence of required arguments. The existing session/role gates and canonical receipt requirements apply. Large package inventories may fail closed at the response size cap. The mocked gateway HTTP suite passed all 12 tests on Git-blob-matched copies. A source-only cross-repository checker is available via python3 -m netrunner_gateway.check --netrunner-checkout /path/to/NetRunner. It compares capability IDs, mobile skill handlers and plan mappings; it never contacts the server or phone. Full registry execution and live authorization remain owner-side checks.
