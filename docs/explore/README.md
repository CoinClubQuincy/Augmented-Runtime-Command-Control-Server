# Explore Mode

Explore Mode is ARC explaining itself. It is a guided, interactive demonstration of how ARC plans, governs, executes and verifies work, for someone who has never operated a server or an agent system.

| | Purpose |
| --- | --- |
| [README](../../README.md) | Understand ARC from the outside |
| **Explore Mode** | Understand it from the inside, with nothing at stake |
| Desktop preview and CLI | Use it: the fixture runtime, or the governed CLI |

Open it with **Explore ARC** in the desktop preview, or on its own:

```bash
python -m arc_cli.portfolio_explore
```

It opens as a separate window. Closing it (Exit Explore, Finish or Escape) leaves the desktop preview exactly as it was.

## Chapters

| Chapter | What the reader can do |
| --- | --- |
| What ARC is | The idea and the five principles: discoverability, bounded agency, evidence, continuity, adaptability |
| Follow a graph | Step through any of the seven fixture graphs; choose to approve, withhold approval, change the plan after submission, or have the executor report a wrong result |
| Who does what | Select each role in the orchestration diagram, and each step of the audit-to-maintain loop |
| Factory OS | See how one piece of work is classified as verified, claimed, failed or stalled |
| Tools and the registry | Ask for something and see the registered command, its effect and how it is gated, or that ARC has no such action |
| Artifacts and the Library | Walk the objective-to-artifact chain; bring a new tool through intake and try to use it too early |
| Who may do what | Choose who is acting, what it would change and whether a person approved; change one detail of an approved request |
| Receipts and proof | Quietly edit a receipt and watch the chain reject it; see what the project has actually verified |
| Glossary | Every term, with the ones shared with NetRunner marked |

Every explanation has three depths: **Simple** (no background needed), **Detailed** and **Technical**. Cards, diagram parts and underlined words open an explanation in the side panel.

## Simulation guarantees

Explore Mode must be safe to open on any machine, with no setup.

- **No runtime.** `arc_cli/portfolio_explore.py`, `explore_content.py` and `explore_sim.py` import only `tkinter`, `argparse`, the attribution module and the fixture graph's pure functions. They never import the fixture client, gateway or store, and never open files, sockets or processes. `tests/test_explore.py` fails if that changes.
- **No external actions.** Opening it, and anything done inside it, starts no worker, contacts no server or model, reads no credential and writes no state. The desktop's button passes only its window, not its client.
- **Real rules, fixture data.** The graph chapter runs the fixture worker's own `graph`, `fixture`, `perform`, `verify` and `digest` functions in memory, and reproduces its plan-drift check and receipt chain. The registry examples are real commands, checked against `arc_cli/registry.json`; the effect ladder is checked against `arc_cli/policy.py`. The governance demonstration is a simplified form of `policy.authorize()`, labelled as such.
- **Labelled.** The header says *Simulated · nothing here is real or sent anywhere*, and each demonstration carries a *Simulated* tag.

## Simulated versus verified

Explore Mode acts things out, so it also says what is real. The status list in *Receipts and proof* mirrors the README's [Capabilities and maturity](../../README.md#capabilities-and-maturity) table, with these labels:

| Label | Meaning |
| --- | --- |
| Simulated here | Acted out inside Explore Mode with fixture data |
| In the code | Written and reviewed, not yet observed working end to end |
| Unit tested | Automated tests check the behaviour |
| Built in CI | Checked on every change by the repository's workflows |
| Fixture run | Observed working against deterministic fixture data, not production |
| Live | Observed against real infrastructure |
| Planned | On the roadmap, not built |

No area is labelled live. The tests refuse a capability row that is not in the README table, or that claims live.

## Shared vocabulary with NetRunner

NetRunner Desktop has a complementary Explore Mode. The two use the same words with the same meanings: graph, end condition, independent evaluation, approval, receipt, evidence level, simulated, authority and ARC. See [VOCABULARY.md](VOCABULARY.md). Each repository keeps its own copy and tests it; neither depends on the other.

## Limits

- Read-aloud is not offered here. NetRunner's Explore Mode reads with on-device voices in the browser engine; doing the same from Tkinter would need a platform speech process, which this window deliberately never starts.
- Tkinter's accessibility support is limited. Every control is a standard button, radio button, list or table reachable with Tab, and each diagram has an equivalent row of buttons, but screen-reader behaviour has not been verified on each platform.
- The window is designed for 1200 × 800 and will not shrink below 1180 × 790.

## Changing Explore Mode

- Text lives in [`explore_content.py`](../../arc_cli/explore_content.py) as plain data, so it can be reviewed like documentation. Simulations are pure functions in [`explore_sim.py`](../../arc_cli/explore_sim.py).
- Write the `simple` layer for someone with no technical background. Put modules, contracts and limits in `technical`.
- Never present simulated output as a result. If a capability's maturity changes, update the README table and `CAPABILITIES` in the same pull request.
- Run `python -m unittest tests.test_explore -v` and, with a display, `python -m arc_cli.portfolio_explore --check`.
