# Build and run ARC Desktop (fixture edition)

This branch adds native desktop bundle generation. Builds are unsigned development archives, not production installers. The fixture worker never invokes live infrastructure providers.

| OS | Launcher inside the extracted archive |
| --- | --- |
| Windows | ARC-Desktop/ARC-Desktop.exe |
| macOS | ARC-Desktop.app |
| Linux | ARC-Desktop/ARC-Desktop |

Download artifacts only from successful [portfolio workflow runs](https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server/actions/workflows/portfolio-readiness.yml). Keep the complete extracted bundle together. The artifacts are OS- and CPU-architecture-specific; compatibility beyond the tested runner is not established. The macOS app is not notarized. No signed Windows installer or Linux package is claimed.

## Source quickstart

Windows PowerShell:
```powershell
git clone --branch portfolio/presentation-readiness https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server.git
Set-Location Augmented-Runtime-Command-Control-Server
py -3 -m arc_cli.portfolio_desktop
```

macOS/Linux:
```bash
git clone --branch portfolio/presentation-readiness https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server.git
cd Augmented-Runtime-Command-Control-Server
python3 -m arc_cli.portfolio_desktop
```

Source use requires Python 3.10+ and Tk. Choose Start local demo: ARC automatically creates a per-user state directory. No API key, cloud account or privileged access is required. Select a fixture objective, inspect the plan and approve it. Close the window and reopen with Start local demo to reconnect. Stop fixture runtime explicitly to stop the worker.

## Build on the target OS
```bash
python -m pip install -r requirements-desktop-build.txt
python scripts/build_desktop.py --smoke
```

Linux needs a graphical display or Xvfb. The smoke test opens an actual native window, starts a detached worker, authorizes a fixture objective, closes the UI, reconnects, and checks exactly one execution. The CI job uploads an archive only after the smoke test passes. Signing, installer UX, native runtime integration, full graph UI, MCP interoperability, and independent security review remain separate release gates.
