# Governance and execution truth

## Identity, authority, and governance

Identity, institutional role, seat lease, jurisdiction, approval, and model sufficiency are separate. A more capable LLM does not automatically receive more permissions. A seat is a resource lease, not a statement in a prompt. Consequential actions require an applicable approval or confirmation; destructive actions require stricter bound approval and recovery considerations.

| Effect | Meaning |
| --- | --- |
| Observe | Inspect without mutating the target |
| Record | Append an institutional record |
| Mutate | Change state within authorized scope |
| Consequential | Require an appropriate approval or confirmation |
| Destructive | Apply stricter target, approval and recovery controls |

The canonical request includes command identity, arguments, requester, model and registry policy. Changed requests cannot inherit a prior bound approval. A dry run must not mutate the target; redacted audit records may still be written. A provider returning success does not guarantee that the intended state exists.

See [governance](../../docs/portfolio/GOVERNANCE.md), [CLI contract](../../docs/CLI-ARCHITECTURE.md), and [reconciliation ledger](../../docs/RECONCILIATION.md) for the implemented boundaries and unresolved legacy migrations.

Use owner-only session credential files with the supported --session-file option. Do not place literal session tokens in command arguments. Preserve separate identity, authority, seat, effect, model sufficiency and approval. Review [CLI architecture](../CLI-ARCHITECTURE.md), [evaluation](../LLM-EVALUATION.md) and [reconciliation](../RECONCILIATION.md). The fixture prototype's approval hash is not production authentication.
