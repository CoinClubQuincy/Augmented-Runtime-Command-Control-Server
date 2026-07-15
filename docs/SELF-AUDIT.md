# Factory OS Self-Audit

Run `arc-spine self audit` before planning consequential work and after a
deployment, incident, automation change, or recovery event.

Scopes: `full`, `governance`, `continuity`, `adapters`, `documentation`, and
`security`.

The audit is read-only. It checks registry validity, stalled ledger requests,
approval visibility, registered automation substrate availability, required
continuity artifacts, operating-doctrine presence, and owner-only ledger
permissions. Failed checks are evidence-backed findings; they must become a
ticket/work order/plan rather than an untracked manual fix.
