# Changelog

## Unreleased

- 2026-12-06: Explore Mode (`python -m arc_cli.portfolio_explore`, or **Explore ARC** in the desktop preview): a separate, simulated guided tour of graph architecture, orchestration, Factory OS, tools, artifacts, execution governance and verification, using the fixture graph's own functions in memory. No client, runtime, network or file access; vocabulary shared with NetRunner. See `docs/explore/`.
- 2026-12-06: relicensed from Apache-2.0 to CPAL-1.0 with Exhibit B attribution required in Larger Works (LICENSE, NOTICE, `pyproject.toml`, `arc_cli/attribution.py`); the desktop preview shows the attribution from launch. Commit 8c4713a and earlier remain Apache-2.0.
- 2026-12-06: licensed under Apache-2.0 (LICENSE, NOTICE, `pyproject.toml` license field); licensing docs updated.
- 2026-12-06: `feat/netrunner-foundation` (read-only NetRunner gateway, durable observation jobs, routing policy, 28 tests) and the portfolio work below merged into `main`. Full suite: 102 tests passing on the merged tree; CI now runs on `main`.

- Expanded public README, architecture atlas, LLM context and registry-derived inventory.
- Isolated synthetic governance exercise and seven deterministic persistent fixture graphs.
- Authenticated fixture gateway, native desktop preview, explicit model chat adapters and optional fixture MCP bridge.
- Documentation and isolated test workflow.

Not a production release. Native graph execution, final desktop packaging, model handoffs, MCP interoperability, licensing and security certification remain open.
