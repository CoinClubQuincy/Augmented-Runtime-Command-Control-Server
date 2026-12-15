# Explore Mode vocabulary

ARC's Explore Mode and NetRunner Desktop's Explore Mode explain themselves with one vocabulary, so a reader who learns a word in one project can rely on it in the other. Neither project depends on the other: each keeps its own copy of this table, and each project's tests check its own copy against the words its application shows.

## Shared with NetRunner

These rows must read identically in both repositories. Change them in both places together. The deeper explanations (Detailed and Technical) may differ, because they describe each project's own implementation.

| Term | Meaning |
| --- | --- |
| Graph | A plan drawn as cards connected by arrows: where you start, the steps, and what “done” means. |
| End condition | The sentence that says when the work is finished. It is protected, so it cannot quietly change. |
| Independent evaluation | A separate check that the work really meets the goal, made by someone other than whoever did the work. |
| Approval | Your yes to one specific action. Change anything about the action and the yes no longer counts. |
| Receipt | Proof of what actually happened: done, failed, or unknown. |
| Evidence level | How sure we are that a feature works: from “the code exists” up to “seen working for real”. |
| Simulated | Acted out with made-up data so you can see how something works. Nothing real happens. |
| Authority | The part that decides whether an action is allowed. It follows your rules, not the AI's opinion. |
| ARC | A separate server project that keeps long-running work going and can answer questions about the machines it looks after. |

## ARC only

| Term | Meaning |
| --- | --- |
| NetRunner | A separate project: a voice-first assistant on your phone and desktop. It can read ARC's status but never asks ARC to run anything. |
| Registry | The list of every action ARC knows how to do, with what each one is allowed to change. |
| Effect | How much an action can change: observe, record, mutate, consequential or destructive. |
| Factory | ARC's word for any ongoing operation (a build, an incident, a handoff) run through the same steps and judged by the same evidence. |
| Artifact | A concrete thing ARC produced or acquired, such as a file or a build, kept with the evidence of where it came from. |
| Library | ARC's memory of what it knows and how sure it is, with where each fact came from and when. |

The source of truth for the window is [`arc_cli/explore_content.py`](../../arc_cli/explore_content.py); `tests/test_explore.py` fails if a row here drifts from it. NetRunner's copy is [`Docs/explore/VOCABULARY.md`](https://github.com/CoinClubQuincy/Netrunner/blob/main/Docs/explore/VOCABULARY.md).
