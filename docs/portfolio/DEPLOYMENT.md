# Real runtime deployment boundaries

## Using the actual runtime

**Do not run host installers, timers, or write operations on a workstation just to evaluate ARC.** The source includes paths, providers and service assumptions from its original environment. A normal Python installation is not equivalent to a working deployment.

The Python project declares `arc` and `jr` entrypoints and Python >=3.10. On a supported, deliberately provisioned test environment, the implementation should be inspected in this order:

| Step | Purpose |
| --- | --- |
| Review provider and state configuration | Ensure no production endpoints or credentials are inherited |
| Establish bounded identity | Scope the operator and target permissions |
| Validate registry and dependencies | Check the available command contracts and provider prerequisites |
| Inspect available commands | Discover effects, maturity and required authority |
| Exercise read-only parity | Verify expected observations against independent sources |
| Review a dry-run preview | Check target, policy, rollback and evidence before allowing writes |
| Verify a fixture-backed action | Confirm a real dispatch receipt and independent postcondition |

Examples of documented CLI grammar for a **configured test host** (not generic first-run instructions):

```text
arc command list
arc command show vm.list
arc command show vm.destroy
arc intent plan "list virtual machines"
```

Consult [deployment boundaries](../../docs/portfolio/DEPLOYMENT.md), [transfer runbook](../../docs/TRANSFER-RUNBOOK.md), and [server coverage](../../docs/SERVER-COVERAGE.md) before actual installation. Use secure owner-only credential files where supported, not literal tokens in arguments. Never enable test identity overrides in production.

The fixture gateway is a separate local-only evaluator, not a production gateway. Never publish it directly. Cross-platform installers and host profiles require independent verification.
