# Full Augmentation Control-Loop Audit

This audit distinguishes code that is implemented in the public ARC checkout from
the private Bureauify deployment/session bridge. A queue record is not counted as
delivered until the receiving adapter acknowledges it.

## Control-loop status

| Layer | Current state | Required repair |
|---|---|---|
| Objective and work records | Implemented | Keep one durable owner, verifier, evidence and state per work item. |
| Agent registration and heartbeat | Implemented | Supervisor must run reconciliation periodically. |
| Stale-agent detection | Implemented | `factory reconcile` drains stale agents. |
| Stale assigned-job recovery | Implemented | Jobs that never started are returned to `queued`. |
| Active-job recovery | Implemented | Jobs that may have side effects become `interrupted`; they are never replayed automatically. |
| Durable outbound delivery | Existing private gateway | Do not add a second public queue. Use the already-authorized Bureauify gateway queue. |
| Session adapter | Existing private gateway | Install the authorized gateway build; add only suggested-text detection and preserve refusal/busy receipts. |
| Suggested-prompt handling | Not in this checkout | The bridge must distinguish UI suggestions from founder-authored text or avoid the UI entirely. Queue delivery should be authoritative. |
| Release policy H-1 | Intentionally private | Install and wire only in the Bureauify deployment repository/ARC host. Do not place it in this public repository. |
| Review launch delegation | Not in this checkout | Private release lane must launch scoped reviews under H-1 authority and retain receipts. |
| Merge/deploy executor | Generic governance primitives only | Private Bureauify lane must connect reviewed candidates to affected-component deploys, rollback, smoke test and served-version readback. |
| Production proof | Not established here | Every release needs a live smoke test and served-revision receipt. |

## Delivery contract for the private session bridge

1. The supervisor uses the existing private gateway queue with a stable idempotency key.
2. The gateway sends only to the intended session.
3. The gateway distinguishes suggested text from founder-authored text before clearing or submitting anything.
4. The gateway acknowledges only after the session confirms receipt.
5. Busy, refused, expired, or transport-failed delivery remains separately recorded and retryable.
6. The supervisor reports durable delivery state, never “sent” merely because a request was attempted.

## Acceptance gate for full augmentation

Full augmentation is not complete until a fresh test proves:

`objective → dispatch → durable delivery → session receipt → implementation → tests → review → merge → affected deploy → live smoke test → served-version receipt`

The public ARC repository supplies independent work-recovery only. The existing private gateway supplies session delivery. The remaining work is installing that authorized gateway build, adding suggested-text detection, and wiring the private Bureauify release lane—not creating another public queue.
