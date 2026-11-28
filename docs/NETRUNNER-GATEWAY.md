# NetRunner gateway v1 — Arc-owned adapter

The mobile application remains independent. This opt-in gateway exposes eight fixed read-only Arc capabilities: system.status, system.inventory, storage.status, service.list, vm.list, container.list, toolchain.status, security.status. GET /v1/capabilities advertises the static candidate allowlist; each actual observation independently checks the live Arc registry and dispatches through the bounded Arc session. Discovery is not an authorization grant. GET /v1/observe/<id> executes one observation; GET /v1/status remains a compatibility alias.

The adapter requires a canonical arc.result/v1 success envelope with matching command ID and request ID. It requests verbose JSON, because plain JSON output can omit the execution receipt. Unsupported commands, POST requests and failed observations do not execute arbitrary shell text. No remote mutation, arbitrary target, exploitation, or unrestricted terminal is exposed. No security-assessment job execution or streaming is implemented.

Run only after independent review, from the repository root with the gateway module and owner-only token and session files. Use a dedicated, short-lived, least-privileged non-production Arc identity. The Python server binds 127.0.0.1:8765 only; no listener, daemon, timer, firewall or deployment changes are made by this branch.

Place the loopback service behind an owner-configured HTTPS reverse proxy restricted to authorized clients on the private LAN or tailnet. Use a certificate trusted by the iPhone, enforce ACLs, disable public ingress, rate-limit requests, and prevent credential/response logging. Verify direct LAN access with WAN disconnected. The phone holds a distinct bearer credential in Keychain, never the Arc session token. Rotate credentials independently.

## Evidence and acceptance

The 8 routing reference tests and 8 HTTP gateway tests passed in an isolated Linux environment on files with Git blob hashes matching the branch. The HTTP tests use a mocked Arc executor; they do not certify real registry dispatch, actual authorization or the live Arc server. The Swift client's routing implementation is independent of the Python reference policy.

Before activation: run full Arc CI, verify all eight command effects and roles against the deployed registry, inspect actual ledger receipts and redactions, test invalid/revoked session behavior, verify endpoint authentication and isolated LAN/Tailscale paths, apply proxy resource/rate limits and check that existing workloads are unaffected. Do not claim full integration until the physical device and production-independent acceptance tests pass.
