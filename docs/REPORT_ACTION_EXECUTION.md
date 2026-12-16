# Report-driven action execution contract (proposed)

An external intelligence client may project preparation results into customer-facing reports. ARC must remain the owner of governed execution, while the client owns authentication, presentation and document access. This specification does not introduce or authorize a live provider.

- Ingest only normalized, provenance-linked source records and tenant-bound evidence via authorized services. Keep private evidence out of public repositories and logs.
- Publish versioned preparation results with explicit unknowns and negative qualifications. Bind actions to current opportunity revision, evidence references, package digest and tenant.
- Group compatible fact requests; preserve separate authorization and signature obligations for distinct documents and effects. Report presentation is not approval.
- Integrate through existing registry, policy, dispatcher, graph state and verification interfaces; do not create a second execution authority. No generic shell or user-supplied adapter code execution.
- Verify actor, tenant, account, destination, effect, exact input and attachment hashes, and approval expiry before dispatch. Revalidate immediately before execution. Invalidated or superseded plans pause.
- Record an idempotency key, attempt state, and independent evidence. An ambiguous provider outcome requires reconciliation before any new attempt. Explicit user policy controls retries and corrective actions.
- Return versioned outcomes and receipts to the client, preserving audit history; report completion and external completion are separate states.
- Acceptance: synthetic multi-tenant replay, stale evidence and revision, distinct signature obligations, approval tampering, duplicate prevention, crash recovery, ambiguous provider response, and independent verifier rejection. Live integration is a separate acceptance gate requiring authorization.

The local procurement preparation module in draft PR #7 is an initial substrate, not native dispatcher integration or production certification. No business-specific private data belongs in this public contract.

## Procurement observation freshness

Preparation evaluates current stored records, not a historical snapshot. The default maximum observation age is seven days; callers may set an integer from 1 to 365 based on independently verified source cadence and urgency. This is a conservative configurable policy, not proof that an opportunity remains open. An observation at or beyond its age limit, a source failure, or an observation after the evaluation time requires research. A partial scan never refreshes records it did not observe. A complete scan means the authorized acquisition service verified the entire defined source scope; an older record absent from that scan is retained but requires renewed verification, not assumed closed or deleted. The complete-scan watermark persists across partial scans and restarts. Migration can recover the last complete scan only if it is still the latest source observation; earlier unrecorded history requires independent reconciliation.

Current observation timestamps are included in draft fingerprints. Research-blocked opportunities are excluded from founder fact/signature queues until research is resolved. Reobservation can restore freshness without changing the original content revision. No source freshness heuristic authorizes submission; verify current official opportunity status, evidence, requirements and approval immediately before any consequential action.
