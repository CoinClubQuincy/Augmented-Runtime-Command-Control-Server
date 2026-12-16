# Security gates

Every change to ARC passes the same checks on a contributor's machine, in CI, and before a build is published. Each check fails closed: if a scanner cannot run, finishes with an error or finds something unreviewed, the change does not go forward.

A passing scan is evidence, not proof, that no secret is present. A secret that was ever pushed is treated as exposed even after the file is deleted. It is rotated through its issuer and recorded as an incident.

## On your machine

```bash
git config core.hooksPath tools/hooks
brew install gitleaks   # or your platform's package
```

- **`pre-commit`** runs `tools/secret_scan.py` over tracked files, then `gitleaks git --staged` over the staged changes.
- **`pre-push`** runs Gitleaks over every commit about to be pushed. If Gitleaks is missing, the push stops.

## In CI

| Workflow | Job | What it checks |
|---|---|---|
| `security-gate.yml` | Secret history scan | `tools/secret_scan.py` over tracked files (binaries included), then Gitleaks and TruffleHog over every commit on every fetched ref. Results are triaged against `.security-baseline.json`. |
| `security-gate.yml` | Workflow lint | actionlint and zizmor (medium and above) over `.github/workflows`. |
| `security-gate.yml` | Dependency vulnerabilities | OSV-Scanner over the pinned desktop build requirements. |
| `codeql.yml` | CodeQL | `security-extended` queries for Python and for the workflows. |
| `portfolio-readiness.yml` | Desktop build | `tools/secret_scan.py --artifacts` over each built bundle, including every zip and tar member, before it is uploaded. |

How the gate itself is protected:

- **Verification is off.** No scanner ever sends a found value to a provider to test it.
- **Scanners are pinned.** `tools/security/install-scanners.sh` installs each one at a fixed version and checks the SHA-256 published with that release. A mismatch stops the job.
- **Actions are pinned** to full commit SHAs.

## Reviewed findings

`.security-baseline.json` lists scanner hits that a person has reviewed and found not to be secrets, such as the redaction self-test fixtures. Each entry names one exact occurrence (scanner, rule, commit, file and line) and carries a classification and a reason. There are no path or detector wildcards, so the same rule on another line, in another file or in a later commit still fails. An entry without a reason makes the gate fail.

`.secret-scan-allow` does the same for `tools/secret_scan.py`, one `<path-glob> <rule> <reason>` per line. It can never exempt private keys or secret-bearing file types.

To add an entry:

1. Confirm the value is not a credential, key or seed. Use its context, never by testing it against a service.
2. Record why in the entry.
3. Have the change reviewed like any other.

## Repository settings these gates rely on

The checks only block a merge once branch protection on `main` requires them. The owner applies those settings; this repository does not change them. The required checks are:

- Secret history scan, Workflow lint, Dependency vulnerabilities (from `security-gate.yml`);
- `CodeQL (python)` and `CodeQL (actions)`;
- the existing portfolio-readiness jobs.
