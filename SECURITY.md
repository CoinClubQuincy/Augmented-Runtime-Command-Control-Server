# Security

Do not use production credentials, real private files or host providers for portfolio demonstrations. Treat external documents, model output and acquired artifacts as untrusted. Identity and intelligence remain separate. Prefer owner-only credentials; never publish tokens, keys, private topology or unredacted receipts. The fixture gateway binds to loopback and is not a production access boundary. Report suspected vulnerabilities privately to the verified maintainer; do not expose credentials or exploitation details publicly. A dedicated disclosure channel, full secret-history scan, dependency audit and independent security review are release gates. See [governance](docs/portfolio/GOVERNANCE.md) and [verification](docs/portfolio/VERIFICATION.md).

## Repository secret policy

No credential, API key, private key, wallet seed, host account, home-directory path, private address or tailnet name belongs in this repository or its history. Secrets live only in the [ARC Key Service](docs/KEY-SERVICE.md), sealed by the host's TPM or OS key store, never in tracked files, environment variables or plain files. On a server, the [credential broker](docs/CREDENTIAL-BROKER.md) is the only reader of those secrets and serves each workload only its own grant. The checks that enforce this on every commit, push, pull request and build are described in [Security gates](docs/SECURITY-GATES.md).

- `tools/secret_scan.py` runs on every pull request and push (`secret-scan` job). Run `python3 tools/secret_scan.py` before committing and `python3 tools/secret_scan.py --history` to audit every reachable blob. Findings print masked.
- A deliberate fixture, such as a redaction self-test, carries `secret-scan: allow` with a reason on the same line. The marker never exempts private keys or secret-bearing file types.
- `.gitignore` excludes environment files, key stores, certificates and credential files.
- GitHub secret scanning and push protection are enabled; `main` refuses force-pushes and deletion and accepts changes only through pull requests.
- Workflow actions are pinned to commit SHAs and check out without persisted credentials.
- The Library refuses to write when its signing key cannot be read or created; it never falls back to a predictable key.
- systemd units are templates (`@ARC_USER@`, `@ARC_HOME@`); render them per host with `scripts/render-systemd-units.py`.

If you find exposed material, report it privately; do not open a public issue quoting it.

