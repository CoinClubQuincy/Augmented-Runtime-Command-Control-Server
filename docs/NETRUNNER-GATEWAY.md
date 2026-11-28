# NetRunner gateway v1 — Arc-owned adapter

The mobile repository remains independent. This adapter exports one read-only capability, system.status, over GET /v1/status. No generic command, arbitrary target, shell, or write endpoint is provided. Arc's registry and bounded session remain authoritative; its existing ledger records the underlying invocation.

Run only after review, from the repo root with `python3 -m netrunner_gateway.server --token-file <owner-only gateway credential file> --session-file <owner-only bounded Arc session file>`. Use a least-privileged non-production identity and short-lived Arc session. The gateway binds 127.0.0.1:8765 only, and is not started by this change.

Publish via an owner-configured HTTPS reverse proxy restricted to authorized clients on the private LAN or tailnet. Use a certificate trusted by the iPhone, enforce network ACLs, disable public ingress, rate-limit requests, and prevent proxy logging of credentials or response bodies. Direct LAN access with WAN disconnected must be independently tested. No plain HTTP client mode. No automatic public fallback.

The mobile client uses a separate gateway bearer credential stored in Keychain. Do not send the Arc session token to the phone. Rotate both credentials separately. The gateway's bounded Arc session must not be a Command or root session.

Acceptance before deployment: run the unit tests, verify the exact system.status effect and role against the live registry, review redaction, inspect the canonical ledger receipt, test expired/revoked sessions and wrong tokens, verify TLS identity and isolated LAN access, and confirm no change to production workloads. This is a synchronous status proof of concept, not a certified remote execution service. Job streaming, scoped capability discovery, cancellation, and further approved operations remain future work.
