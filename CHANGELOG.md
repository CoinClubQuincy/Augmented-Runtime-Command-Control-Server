# Changelog

## Unreleased

- Capability audit integrated from PR #3; restores relation routing and reconciles the generated inventory against the consolidated repository. Source classification is not runtime acceptance.

- Explore Mode simulated guided tour integrated from PR #2; fixture-only, no client credential or execution authority. Combined desktop and simulation checks pending.

- AIP 0.1 fixture runtime and shared protocol schemas, fixtures and conformance tools integrated from PR #4; consolidated runtime conformance and native provider acceptance remain pending.

- 2026-12-06: ARC Key Service (`arc_cli/keyservice.py`, `arc-keys`, docs/KEY-SERVICE.md). Secrets are sealed per version by a host protector (systemd-creds with TPM2, macOS Keychain, Windows DPAPI, Secret Service, passphrase, or opt-in AWS KMS) in an owner-only vault with rotation, revocation and a hash-chained audit log that never holds values. The Library signing key and the NetRunner gateway token can come from it; `ARC_LIBRARY_SIGNING_KEY` is refused.
- 2026-12-06: security hardening. Library signing key fails closed (`LibrarySigningKeyError`) instead of falling back to a path-derived key; host account, home paths and server name removed from code, units and docs; host-specific audit and passover documents removed; systemd units become templates rendered by `scripts/render-systemd-units.py`; repository secret gate `tools/secret_scan.py` in CI; workflow actions pinned to SHAs without persisted credentials; `.gitignore` covers key and credential files. Removing a file does not remove it from history: see SECURITY.md.
- 2026-12-06: relicensed from Apache-2.0 to CPAL-1.0 with Exhibit B attribution required in Larger Works (LICENSE, NOTICE, `pyproject.toml`, `arc_cli/attribution.py`); the desktop preview shows the attribution from launch. Commit 8c4713a and earlier remain Apache-2.0.
- 2026-12-06: licensed under Apache-2.0 (LICENSE, NOTICE, `pyproject.toml` license field); licensing docs updated.
- 2026-12-06: `feat/netrunner-foundation` (read-only NetRunner gateway, durable observation jobs, routing policy, 28 tests) and the portfolio work below merged into `main`. Full suite: 102 tests passing on the merged tree; CI now runs on `main`.

- Expanded public README, architecture atlas, LLM context and registry-derived inventory.
- Isolated synthetic governance exercise and seven deterministic persistent fixture graphs.
- Authenticated fixture gateway, native desktop preview, explicit model chat adapters and optional fixture MCP bridge.
- Documentation and isolated test workflow.

Not a production release. Native graph execution, final desktop packaging, model handoffs, MCP interoperability, licensing and security certification remain open.
