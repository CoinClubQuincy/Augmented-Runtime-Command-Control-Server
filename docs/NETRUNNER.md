# NetRunner — mobile Arc client

Status: foundation only; not deployed.

NetRunner is a local-first conversational iOS agent based on PhoneClaw (https://github.com/kellyvv/PhoneClaw, Apache-2.0). The phone owns local inference, native permissions, user intent and the execution journal. Arc supplies governed remote capabilities over an authenticated LAN or Tailscale connection. No cloud inference is required for local operation.

## Architecture decisions

- Keep the upstream iOS application in a separately maintained source checkout/fork; retain license and notices, pin an upstream commit, review dependencies and record provenance before building.
- Use Arc's canonical registry, session identity, dispatcher, policy engine, transaction ledger and approval contracts. Do not add an unrestricted command-execution endpoint or bypass the spine.
- Capability selection is based on explicit contracts, not model-generated shell text. Arc re-authorizes each request independently. Never treat route selection as authorization.
- Default to local execution when supported. Offline mode permits no network delegation; LAN mode accepts a configured, authenticated LAN endpoint; remote mode accepts a configured, authenticated tailnet endpoint. Never silently fall back to public internet or cloud inference.
- Report actual execution host and evidence in results. No success without a verified receipt.
- Security assessments are limited to explicit authorized asset scopes; intrusive testing is isolated from production workloads and independently approved. This first milestone is inventory, configuration review, and read-only health checks only.

## Milestones and acceptance gates

1. Source acquisition: clone PhoneClaw in a separate checkout, record exact revision and license, audit model downloads, analytics and networking, build and run on a physical iPhone. No modifications to Arc's running services.
2. Offline baseline: cold launch with all radios off, execute local tools, verify no outbound traffic; add local persistent memory and native permission checks.
3. Arc integration: capability discovery filtered by caller; bounded session issuance/revocation; request IDs, typed arguments, canonical result envelopes, redacted logs, cancellation and reconnection. Begin with read-only registry/status requests.
4. Transport: authenticated direct LAN and Tailscale endpoints; verify LAN with WAN disconnected; confirm host identity, fail closed on unavailable routes, validate credential storage in iOS Keychain.
5. Device and service expansion: authorized local files, Shortcuts, API connectors, and approved Arc operations. Reuse existing Arc policy for each.
6. Security certification: dependency review, negative authorization tests, injection resistance, replay prevention, target scoping, isolation, timeout/resource budgets and evidence review before enabling any consequential operation.

## Initial implementation

`netrunner/routing.py` is a transport-independent reference policy for choosing a host. It performs no network calls and grants no authority. The real client and Arc adapter must independently validate transport and authorization. `tests/test_netrunner_routing.py` specifies fail-closed routing behavior.

Upstream source is not vendored by this commit. A build requires a separate source acquisition and macOS/Xcode signing environment. No new services, agents, timers, network listeners, credentials, or deployment changes are introduced by this foundation.
