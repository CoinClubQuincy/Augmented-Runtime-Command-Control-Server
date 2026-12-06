# ARC public overview

## Intelligence is temporary. Operations are persistent.

ARC's defining proposition is **persistent, model-independent, governed automation**. ChatGPT, Claude, Codex and local models are intended to participate in an operational environment whose lifetime does not belong to their conversations. Objectives, plans, authority, execution checkpoints, knowledge and verification evidence belong to the runtime.

An approved deterministic graph can continue when its initiating client disconnects, provided the runtime and worker remain online. An intelligence-dependent node must use an available, authorized model or pause; it cannot pretend to have reasoned or silently transfer private data. A local host that is powered off cannot execute, while an independent remote host may continue. Restart recovery must be supported by durable state.

```mermaid
flowchart TD
  H[Human objective] --> C[ChatGPT / Claude / Codex / local model]
  C -->|Submit bounded intent| R[Persistent ARC runtime]
  R --> G[Graph plan and approvals]
  G --> W[Independent workers]
  W --> E[Verification and receipts]
  E --> R
  R -->|Reopen or reconnect| C
```

The portable fixture worker in this repository demonstrates durable checkpoints, independent execution and reconnection. It does not yet prove cross-provider reasoning handoff or arbitrary live-runtime graph persistence. See [continuity architecture and acceptance gates](../../docs/portfolio/CONTINUITY.md).

## What is ARC?

A computational environment is more than a collection of executables. It has objectives, resources, people, services, dependencies, information, permissions, history, and constraints. ARC makes those relationships explicit and gives operators and AI agents a consistent way to navigate them.

At the implementation level, the shared Python command spine exposes a command registry, policy checks, session identity, dispatch, transactional state, and provider adapters. The wider architecture describes how that spine connects to institutional workflows, knowledge acquisition, integrity inspection, and evidence-based planning. The public repository does not necessarily contain the whole deployed institution.

ARC is not a foundation model, a replacement for an operating system, a general-purpose shell exposed to an LLM, or a guarantee of autonomous success. It coordinates existing tools rather than replacing them.

## Why ARC exists

The difficulty of operating complex systems is often not a shortage of tools, but a shortage of legibility. A human or agent must repeatedly reconstruct what exists, what is healthy, what is allowed, what should happen next, and whether a prior action worked. Knowledge becomes scattered across logs, prompts, repositories, services, and people.

ARC's design attempts to replace that fragmentation with five principles:

1. **Discoverability:** capabilities should be searchable through a common registry.
2. **Bounded agency:** an action requires explicit identity, scope, and authority.
3. **Evidence:** claims about outcomes need postconditions and provenance.
4. **Continuity:** decisions, receipts, and findings survive model and operator changes.
5. **Adaptability:** objectives and capabilities are distinct from any particular provider implementation.

```mermaid
flowchart LR
  A[Fragmented tools and knowledge] --> B[Discover and classify]
  B --> C[Governed capability graph]
  C --> D[Bounded execution]
  D --> E[Verified evidence]
  E --> C
```

## Who ARC is for

| Reader | What to examine first |
| --- | --- |
| Executive or client | This introduction, [overview](../../docs/portfolio/OVERVIEW.md), [examples](../../docs/examples/USE-CASES.md) |
| Software engineer | [Architecture atlas](../../docs/portfolio/ARCHITECTURE.md), [demo](../../README.md#five-minute-demonstration) |
| AI engineer | [AI integration](../../README.md#ai-and-model-integration), [LLM evaluation](../../docs/LLM-EVALUATION.md), [registry](../../arc_cli/registry.json) |
| Infrastructure operator | [Deployment boundaries](../../docs/portfolio/DEPLOYMENT.md), [CLI contract](../../docs/CLI-ARCHITECTURE.md) |
| Security reviewer | [Security policy](../../SECURITY.md), [governance](../../docs/portfolio/GOVERNANCE.md), [verification](../../docs/portfolio/VERIFICATION.md) |
| AI assistant | [llms.txt](../../llms.txt), [consolidated context](../../llms-full.txt) |

You do not need to operate ARC to understand it. If you only have two minutes, read the introduction and architecture diagram; if you have five, try the isolated demonstration.
