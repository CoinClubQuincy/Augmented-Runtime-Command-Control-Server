# ARC Desktop and intelligence connections

**Preview: isolated fixture runtime only.** The desktop is a lightweight Python/Tkinter reference client, not the final Tauri design or a production ARC server. It does not grant access to the existing live command spine.

## Quickstart

From a checkout with Python 3.10+ and Tk installed:

```bash
python -m arc_cli.portfolio_desktop
```

Choose Start local demo, select a private directory, choose a demonstration, and create an objective. Inspect the plan and approve its exact hash. Close the window; the detached local runtime is intended to continue independently. Reopen the application, select the same directory and inspect the run. Stop fixture runtime intentionally when finished. On a powered-off host, resume after restarting instead of expecting execution during downtime.

## Separate interfaces, one fixture worker

```mermaid
flowchart LR
 Desktop --> Gateway
 MCP[AI client via stdio MCP] --> Gateway
 Gateway --> State[(SQLite fixture state)]
 Worker --> State
 State --> Evidence[Graph and receipts]
```

Local gateway binds only to 127.0.0.1. Separate random credentials distinguish AI clients from operators. A client can submit fixed fixture objectives and inspect progress; only an operator can approve the exact plan, cancel, or stop the fixture service. This is a local demonstration security boundary, not a production multi-user authorization system.

## CLI and MCP

```bash
mkdir -m 700 arc-demo
python -m arc_cli.portfolio_api token arc-demo/client.token
python -m arc_cli.portfolio_api token arc-demo/operator.token
python -m arc_cli.portfolio_api serve --db arc-demo/demo.sqlite3 --client-token-file arc-demo/client.token --operator-token-file arc-demo/operator.token
```

On an isolated environment with a reviewed official MCP v1 SDK installed, configure your compatible local MCP client to run:

```bash
python -m arc_cli.portfolio_mcp --client-token-file arc-demo/client.token
```

Tools: arc_demo_catalog, arc_demo_submit, arc_demo_runs, arc_demo_show, arc_demo_evidence. There is intentionally no approval tool. SDK interoperability and actual Codex/ChatGPT connection are not certified; local stdio is not a hosted ChatGPT connector.

## Models and remote connections

The desktop includes separate, explicit one-message chat calls to a local Ollama endpoint or OpenAI API. These do not send ARC state or grant tool access. OpenAI API access and ChatGPT subscriptions are distinct. API credentials are not saved by the desktop. No provider call or account action was used for testing.

Remote client URLs must use HTTPS. The fixture gateway itself only listens on loopback; do not publish it directly. An authenticated TLS reverse-proxy setup, host validation, per-user isolation and network security review are required before remote use. Remote connectivity is not yet verified.

## Verification and remaining work

Run fixture tests with Python unittest discovery. The actual desktop window, detached process lifecycle on each OS, installer/signing, model responses, SDK protocol handshake and production ARC dispatch remain independent gates. The UI is intentionally a reference implementation; the desired Tauri/React shell, interactive graph canvas, streaming, notifications, scheduler, budgets and native credential vault are not implemented.
