# Five-minute introduction

## Five-minute demonstration

The isolated governance demonstration requires Python 3.10+ and a checkout of the repository containing the presentation-readiness changes. It uses only Python's standard library; no external AI model, account, root privileges, service startup or credentials are required.

```bash
git clone --branch portfolio/presentation-readiness https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server.git
cd Augmented-Runtime-Command-Control-Server
python3 --version
python3 -m arc_cli.portfolio_demo --scenario all
```

On Windows, use `py -3` in place of `python3` if that is how Python is installed. Platform portability still requires independent testing.

Expected output from the isolated demonstration:

```text
ARC portfolio demonstration — SYNTHETIC ONLY
PASS  unapproved_blocked
PASS  self_approval_blocked
PASS  changed_target_blocked
PASS  verified_outcome
PASS  idempotent_replay
PASS  idempotency_conflict
PASS  approval_not_transferable
PASS  false_success_not_verified
PASS  receipt_chain_valid
9/9 checks passed
```

Inspect the structured evidence:

```bash
python3 -m arc_cli.portfolio_demo --scenario all --json
```

The JSON includes a schema identifier, scope, individual check results, and hash-linked synthetic events. The demo uses a temporary directory and cleans it up afterward. It cannot control external systems. It demonstrates the governance concept independently of the real dispatcher; it does **not** prove that production providers or approvals have passed the same end-to-end tests. A production-dispatcher fixture test is a separate release gate.

[Detailed quickstart](../../docs/portfolio/QUICKSTART.md) · [Demo source](../../arc_cli/portfolio_demo.py) · [Demo tests](../../tests/test_portfolio_demo.py)

For seven persistent fixture graphs see [graph quickstart](../PORTFOLIO-GRAPH-QUICKSTART.md). For the desktop preview and optional MCP client see [desktop quickstart](../PORTFOLIO-DESKTOP.md). No live providers, external model or credentials are required for fixture tests.
