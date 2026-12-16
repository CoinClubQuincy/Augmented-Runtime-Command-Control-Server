# Roadmap and release acceptance

| Area | Current source or fixture evidence | Remaining gate |
| --- | --- | --- |
| Command spine | 705 registered commands; [source capability audit](../reference/CAPABILITY-AUDIT.md) distinguishes repository handlers and executables from host-dependent providers. Counts are declarations and static source classification, not runtime verification. | Real host capability admission, portable providers and independent per-command evidence before operational acceptance |
| Persistent fixture objectives | SQLite graph, checkpoints, independent worker and client tests | Integrate with native Factory/Library/dispatcher, restart supervision and cross-model handoffs |
| Seven demonstrations | Deterministic virtual records, separate postconditions | Actual registered providers, physical files, immutable tests, failure feedback and independent receipts |
| Desktop | Tkinter reference client, native local launcher | Tauri shell, graph canvas, installers, UX accessibility, native credential vault, full OS tests |
| Model integration | Explicit one-message Ollama and OpenAI adapters | Streaming, provider-specific authentication, governed tool calls, budgets and failover; live tests |
| MCP | Optional fixture-only SDK adapter | SDK protocol verification, native capability access, permission-scoped remote service |
| Continuous objectives | Fixture worker | Persistent recurrence, event triggers, leases, budgets, pause/resume, retries, notifications and scheduling |
| Macro graph | Documented objective-to-capability ontology and deterministic fixture loop | Dynamic planning, cross-domain capability composition and bounded feedback through native authority |
| Generic interoperability (AIP 0.1) | `arc_cli/aip_server.py` serves the Augmentation Interop Protocol (`interop/aip/`) over the fixture graph: the shared conformance suite passes 21/21 with no skips, and NetRunner's generic client verified an objective against it with no ARC-specific code | `native` profile over real registered capabilities; the macro graph's correction stage; TLS for remote clients (per-client scoped, expiring, revocable tokens are in place); `netrunner_gateway` retired once every client uses AIP |
| Provider neutrality (doctrine principles 1–3) | No provider is required: the fixture profile uses none, and model adapters are optional | Provider registry by role, skills and constraints (cost, privacy, context); selection never by provider name; mid-objective provider handoff |
| Security | Existing policy and integrity source; fixture negative tests | Public exposure review, full secret-history scan, dependency audit, independent adversarial testing |
| Public release | CPAL-1.0 license with required attribution, docs and source on `main`; CI on `main` | Clean machine tests, full secret-history scan, reviewed release notes and a verified tagged release |

Do not mark a feature complete because a registry entry, design diagram, fixture test or provider return exists. Record the exact commit, test environment, observed outcome and limitations.

The permanent architecture these gates serve is [`interop/DOCTRINE.md`](../../interop/DOCTRINE.md), kept identical in NetRunner's repository.
