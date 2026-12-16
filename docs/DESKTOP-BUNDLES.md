# Build ARC Desktop

The launcher opens the native AIP client described in [ARC Desktop](ARC-DESKTOP.md). The offline portfolio preview remains separate (python -m arc_cli.portfolio_desktop). The native client requires a runtime origin and a runtime-issued session credential; it does not start or own production workers.

Build the unsigned development bundle on the target OS:

```bash
python -m pip install -r requirements-desktop-build.txt
python scripts/build_desktop.py --smoke
```

The smoke test connects to a temporary fixture runtime, displays an approval without deciding it, and proves that closing Desktop leaves the objective intact. Signing, notarization, distribution, and live runtime acceptance are separate release activities.
