# Changelog

## Unreleased

- 2026-12-06: Child-process environments (docs/CLI-ARCHITECTURE.md §5, `arc_cli/procenv.py`). Every program ARC starts receives a constructed environment instead of ARC's own; registry entries may list extra non-secret names in `env`. Upgrading: a registered command that relied on an inherited variable (for example `GOPATH` or a tool's config directory) must now list it in `env`; the AWS graph reads credentials only from the AWS config (`credential_process`, SSO or a profile), not from static keys in the environment.
- 2026-12-06: Security gates (docs/SECURITY-GATES.md). Pre-commit and pre-push hooks; a CI gate running the repository scanner, Gitleaks and TruffleHog over all history (verification off) with exact-occurrence triage against `.security-baseline.json`, actionlint, zizmor, OSV-Scanner and CodeQL; checksum-pinned scanner installs; desktop bundles scanned member by member before upload. Every check fails closed.
- 2026-12-06: Identity and file-boundary hardening. The operator account comes from the process uid, never `$USER`; the sovereign command role belongs only to the account named in the root-owned `/etc/arc/command-account` (no file, no sovereign account; create it on each host when upgrading), and only that account may assert another identity through `ARC_TRUST_ENV_IDENTITY`. `file.search` checks every file it reads against the deny list and never follows symlinks; credential names (`secrets`, `*.session`, `*.signing-key`, `*.key`, `.env`, and others) are refused under every root.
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
