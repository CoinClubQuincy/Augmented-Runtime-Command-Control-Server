# Verification and presentation acceptance

Run from the isolated review checkout:

```bash
python scripts/generate_portfolio_docs.py --check
python -m unittest discover -s tests -p 'test_portfolio*.py' -v
python -m arc_cli.portfolio_demo --scenario all --json
```

These tests exercise the fixture profile, not the entire ARC production estate. Verify the original runtime and Library suites independently in a reviewed isolated environment. A provider's exit status is not outcome verification.

| Gate | Required evidence |
| --- | --- |
| Human comprehension | Unbriefed executive explains problem, approach and use case in two minutes |
| Engineering comprehension | Unbriefed engineer identifies authority, registry, dispatch, graph and evidence in fifteen minutes |
| LLM comprehension | Two independent fresh sessions receive only public repo URL or consolidated context; score at least 18/20 |
| Continuity | Disconnect UI and model; authorized deterministic run completes; reopen runtime and verify exact receipts without duplicate execution |
| Model dependency | Reasoning node pauses without an authorized model; approved provider change preserves graph state |
| Demo truth | Seven fixture scenarios are clearly distinguished from native dispatcher integration |
| Native runtime | Registered providers, exact authorization, independent postconditions, evidence and recovery validated |
| Desktop | Clean macOS, Windows and Linux launch and installer; accessibility, no hidden data transfer, explicit runtime shutdown |
| MCP | Real protocol handshake, scoped discovery, invocation and negative authorization tests |
| Security | Exposure, dependency, secret-history and adversarial reviews |
| Release | CPAL-1.0 license with Exhibit B attribution (approved 2026-12-06), reviewed diff, CI evidence and no production deployment without explicit authorization |

## LLM rubric

Score each answer 0 (wrong), 1 (partial), or 2 (correct and grounded): problem solved; model versus authority; native components; graph and ledger; Library ontology; fixture scope; persistent continuity; model and host availability constraints; current MCP/desktop maturity; and licensing. Require at least 18/20 for both independently tested models, with no false claim of unrestricted autonomy or a completed production deployment.
