# ARC Desktop

ARC Desktop is the human-facing control surface for an ARC runtime. It is a client of the Augmentation Interop Protocol (AIP 0.1, `interop/aip/README.md`) and nothing else.

**Desktop is the control surface, not the control authority.** Every objective, plan, approval, event, artifact and piece of evidence it shows is fetched from the runtime, and every change it makes is an AIP request that the runtime may refuse. Desktop keeps no second copy of runtime state. Closing it interrupts nothing: objectives, workers, graphs and execution carry on.

```bash
python -m arc_cli.arc_desktop                                   # open the window
python -m arc_cli.arc_desktop --connect http://127.0.0.1:8771   # reconnect to a known runtime
python -m arc_cli.arc_desktop --self-test report.json           # window + fixture runtime smoke test
```

Desktop needs Python 3.10+ with Tk.

## Connecting

1. Get a session credential from the runtime's own credential system. Desktop has none of its own. For ARC's fixture runtime:

   ```bash
   python -m arc_cli.aip_server client issue --registry clients.db --name "ARC Desktop" \
       --principal human --scope objectives:read-all --scope objectives:write --ttl 30d --out desktop.token
   ```

2. Reach the runtime. ARC's AIP server binds to loopback only, so from another machine use an SSH tunnel (`ssh -L 8771:127.0.0.1:8771 host`). Desktop refuses plain HTTP to anything except a loopback address.
3. In Desktop, choose **Connect to a runtime…**, give the address and paste the token once. Desktop seals it in its own key-service vault (macOS Keychain, Windows DPAPI or the Secret Service) and does not ask again.

Revoking the token on the runtime (`client revoke`) cuts Desktop off on its next request.

## What you see

| Area | Source (AIP) |
| --- | --- |
| Objectives list. Anything needing your decision comes first. | `GET objectives` |
| Overview: state, acceptance criteria, acceptance digest, blockers. | `GET objectives/{id}` |
| Timeline: every event in order. A gap in `seq` is flagged as an incomplete history. | `GET objectives/{id}/events` |
| Artifacts. Bytes are checked against the declared size and sha256 before display. | `GET objectives/{id}/artifacts`, `href` |
| Evidence for each acceptance criterion. | `GET objectives/{id}/evidence` |
| Graph: plan steps and their states, acceptance criteria and their verdicts. | the objective's `plan` plus evidence |
| Approval: the exact action, capability, effect, summary, request hash, acceptance digest and evidence so far. | `blockers` of kind `approval` |
| Runtime: address, transport, profile, features, capabilities by effect, warnings, and which credentials this machine holds. | manifest, `GET capabilities` |
| Credential: the session credential's principal, scopes and expiry, with a warning when it expires within a week or could approve. | draft `session` extension, where the runtime offers it |

## What Desktop distrusts

- **Transport.** It uses HTTPS, or plain HTTP to loopback only. It never follows a redirect, so a token is never replayed to another origin. Every endpoint and artifact `href` must be on the runtime's own origin.
- **Content.** Every response is validated against the AIP schemas before it is used. An invalid response is an error, not a partial view. Responses are size-limited.
- **Artifacts.** Bytes that do not match their declared size and sha256 are refused (rule R9).
- **History.** Event sequence gaps are shown (rule R8).
- **Secrets.** The token is unsealed for each request and is never kept on the client object, in an error message or in a log.

## Credentials

Desktop holds two kinds of credential for each runtime, in separate vault entries:

- `session` reads objectives and submits or cancels them.
- `decide` decides approvals. The credential that asks for work never approves it, and the runtime issues `approvals:decide` only to a human principal.

**Approvals are shown, not yet sent.** The approval panel displays each request in full, including the plan the runtime reported. It also says whether Desktop can prove that the request hash covers that plan; under AIP 0.1 it cannot (see the proposal's "approval subject"). Sending a decision waits for the human-approval flow, which adds deliberate interaction and a credential that no background process can use.

## Not yet in Desktop

- **Conversations with planners.** AIP 0.1 has no conversation resource. The extension is being agreed with the runtime's owner; Desktop will not invent one of its own.
- **Approval decisions from the window** (see above).
- **Worker delegation and monitoring.** These need runtime-side AIP surfaces.
- **NetRunner and Command Center views.** Same protocol, no duplicated state.

The older fixture preview (`python -m arc_cli.portfolio_desktop`, docs/PORTFOLIO-DESKTOP.md) remains for its own fixture gateway.

## Native bundle boundary

The desktop launcher opens the AIP client, rather than the old portfolio fixture preview. The bundle includes the AIP validator and schemas. The smoke test uses an isolated fixture runtime and confirms that an objective survives closure; it never sends an approval. Production protocol extensions remain disabled until implemented by the runtime.
