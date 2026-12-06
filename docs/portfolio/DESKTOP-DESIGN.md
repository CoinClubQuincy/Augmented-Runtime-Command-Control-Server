# ARC Desktop: product and implementation design

## Design principle

Chat-first, progressive disclosure, no terminal required for the basic preview. The desktop is a client, not a replacement for the ARC runtime.

```mermaid
flowchart LR
 U[Desktop] --> G[Authenticated gateway]
 M[External MCP client] --> G
 G --> R[Native ARC runtime target]
 R --> P[Policy and registry]
 R --> W[Persistent graph worker]
 R --> L[Evidence and knowledge]
```

## Current reference preview

The Python/Tkinter implementation provides a three-pane native window, local fixture process startup, secure loopback connection, objective list, graph and evidence inspector, explicit approval/cancellation, and ordinary Ollama/OpenAI one-message chat. See [quickstart](../PORTFOLIO-DESKTOP.md). This source has not been interactively verified on supported desktop OSes. Tauri packaging is not implemented.

## Target interface

| Surface | User experience |
| --- | --- |
| Onboarding | Run local ARC, connect remote ARC, or explore fixture mode; verify identity and runtime profile; choose provider and permissions |
| Chat | Simple conversation, attach scoped files, show tool proposals and run references inline; model selector and transfer indicator |
| Objectives | Running, paused, awaiting approval, verified, failed or cancelled; independent runtime status |
| Graph loops | Expand/collapse dependency graph, inspect node inputs, scope, authority, output, verification and receipts |
| Capabilities | Registry-derived searchable tools, maturity, permission and availability; no duplicate manually maintained registry |
| Knowledge | Library search, provenance, uncertainty, contradictions and scoped sources |
| Activity | Approval inbox, events, evidence replay, notifications and emergency stop |
| Settings | Local/remote runtime management, models, credential vault, provider and data-residency policies, resource budgets |

## Target technical stack

Tauri desktop shell, React/TypeScript UI, graph canvas, existing Python runtime behind an authenticated local/remote gateway, versioned events and platform credential vault. The Tkinter preview is a deliberate dependency-light vertical slice, not a decision to abandon Tauri. No model should receive operator credentials or gain authority by changing its provider.

## Acceptance

Clean install; no mandatory terminal or account for fixture mode; explicit local/remote state; keyboard navigation, accessible semantic status, scalable layout, graph inspection, verified run replay, controlled shutdown, no hidden provider transfer, and clear distinction between draft, approved, executed and verified work.
