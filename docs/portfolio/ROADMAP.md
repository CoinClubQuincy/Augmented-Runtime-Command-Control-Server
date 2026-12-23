# Roadmap and release acceptance

| Area | Current source or fixture evidence | Remaining gate |
| --- | --- | --- |
| Command spine | 705 registered commands (611 declared operational, 50 experimental, 44 planned). [Capability audit](../reference/CAPABILITY-AUDIT.md): 245 builtins with a handler, 4 repository executables, 93 standard-tool commands, and 269 declared-operational commands that run host-specific executables this repository does not contain; 14 command ids referenced by tests | Portable provider set or an explicit host profile for host-dependent commands; per-command receipts from a stated host before any command is called verified |
| Persistent fixture objectives | SQLite graph, checkpoints, independent worker and client tests | Integrate with native Factory/Library/dispatcher, restart supervision and cross-model handoffs |
| Seven demonstrations | Deterministic virtual records, separate postconditions | Actual registered providers, physical files, immutable tests, failure feedback and independent receipts |
| Desktop | Tkinter reference client, native local launcher | Tauri shell, graph canvas, installers, UX accessibility, native credential vault, full OS tests |
| Model integration | Explicit one-message Ollama and OpenAI adapters | Streaming, provider-specific authentication, governed tool calls, budgets and failover; live tests |
| MCP | Optional fixture-only SDK adapter | SDK protocol verification, native capability access, permission-scoped remote service |
| Continuous objectives | Fixture worker | Persistent recurrence, event triggers, leases, budgets, pause/resume, retries, notifications and scheduling |
| Macro graph | Documented objective-to-capability ontology and deterministic fixture loop | Dynamic planning, cross-domain capability composition and bounded feedback through native authority |
| Security | Existing policy and integrity source; fixture negative tests | Public exposure review, full secret-history scan, dependency audit, independent adversarial testing |
| Public release | CPAL-1.0 license with required attribution, docs and source on `main`; CI on `main` | Clean machine tests, full secret-history scan, reviewed release notes and a verified tagged release |

Do not mark a feature complete because a registry entry, design diagram, fixture test or provider return exists. Record the exact commit, test environment, observed outcome and limitations.
