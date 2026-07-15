# Governed Security Scan Catalog

Security automation is allowlisted, evidence-producing, and scope-bound.
No Pilot, Junior, or worker receives arbitrary scanner passthrough.

| Command | Scope | Authority |
|---|---|---|
| `security status` | services/firewall/audit state | observe |
| `security scan` | registered passive scan profile | observe |
| `security audit device` | Bureauify-server host audit | bound approval + receipt |
| `security audit lan-owned` | configured owned LAN CIDR only | bound approval + receipt |
| `readiness audit` | Factory evidence readiness | observe |
| `readiness can-admit` | admission decision from receipts | observe |

The LAN audit uses the existing Kali container only after approval. Its target is
fixed by `BUREAUIFY_AUDIT_CIDR`; external targets, credential attacks,
exploitation, persistence, and uncontrolled enumeration are excluded. Every
run produces scrubbed evidence, a finding/work order if needed, and a receipt.
