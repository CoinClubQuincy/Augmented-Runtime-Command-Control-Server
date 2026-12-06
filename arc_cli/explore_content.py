"""Explore Mode content: plain data, reviewed like documentation.

Every explanation has three depths. ``simple`` needs no background, ``detailed`` adds the
reasoning and ``technical`` names the files, contracts and limits. Nothing here performs an
action; ``arc_cli.explore_sim`` acts the demonstrations out with fixture data.
"""
from __future__ import annotations

DEPTHS = (
    ("simple", "Simple", "No background needed"),
    ("detailed", "Detailed", "Adds the reasoning"),
    ("technical", "Technical", "Names files, contracts and limits"),
)


def layers(text: dict, depth: str) -> list[str]:
    """The paragraphs to show at a depth: each depth adds to the one before."""
    order = [d[0] for d in DEPTHS]
    return [text[d] for d in order[: order.index(depth) + 1] if text.get(d)]


# Evidence labels shared in meaning with NetRunner's Explore Mode.
EVIDENCE = {
    "simulated": ("Simulated here", "Acted out inside Explore Mode with fixture data"),
    "source": ("In the code", "Written and reviewed, not yet observed working end to end"),
    "unit": ("Unit tested", "Automated tests check the behaviour"),
    "ci": ("Built in CI", "Checked on every change by the repository's workflows"),
    "fixture": ("Fixture run", "Observed working against deterministic fixture data, not production"),
    "live": ("Live", "Observed against real infrastructure"),
    "planned": ("Planned", "On the roadmap, not built"),
}

# Mirrors the README "Capabilities and maturity" table. Change both together;
# tests/test_explore.py refuses an area the README does not list, and any "live" claim.
CAPABILITIES = (
    {"area": "CLI and discovery", "evidence": ("source", "unit", "ci"),
     "contains": "Shared registry, matching, command descriptions, two CLI views",
     "open": "Clean-host behavior and full integration parity"},
    {"area": "Governance", "evidence": ("source", "unit"),
     "contains": "Policy, identity, approval and lease mechanisms, transaction records",
     "open": "Coverage across all external providers and legacy entrypoints"},
    {"area": "Infrastructure", "evidence": ("source",),
     "contains": "Typed provider adapters and registered operations",
     "open": "Availability and authorization on each target host"},
    {"area": "Knowledge", "evidence": ("source", "unit"),
     "contains": "Library assertions, artifacts, acquisition, qualification, decision traces",
     "open": "Live acquisition and recovery on a newly provisioned environment"},
    {"area": "Integrity", "evidence": ("source",),
     "contains": "Redaction, inspection, qualification and recovery components",
     "open": "Independent adversarial and security review"},
    {"area": "Factory OS", "evidence": ("source",),
     "contains": "Object and evidence projections, operational lifecycle contracts",
     "open": "Complete source freshness and external client parity"},
    {"area": "Agent roles", "evidence": ("source",),
     "contains": "Role doctrine and command surfaces",
     "open": "End-to-end cross-agent orchestration and handoffs"},
    {"area": "Fixture graphs and continuity", "evidence": ("unit", "ci", "fixture"),
     "contains": "Seven deterministic scenarios, persisted graph state and independent worker",
     "open": "Native dispatcher integration, general graph synthesis and bounded feedback"},
    {"area": "Desktop", "evidence": ("source", "ci"),
     "contains": "Tkinter reference preview and loopback fixture gateway",
     "open": "Final Tauri shell, packaging, accessibility and cross-platform interactive testing"},
    {"area": "MCP", "evidence": ("source",),
     "contains": "Optional stdio adapter for fixture tools",
     "open": "SDK handshake, real ARC scopes, hosted-client and production verification"},
)

# The first nine terms are shared word for word (simple layer) with NetRunner's Explore Mode.
VOCABULARY = (
    {"id": "graph", "term": "Graph", "shared": True, "text": {
        "simple": "A plan drawn as cards connected by arrows: where you start, the steps, and what “done” means.",
        "detailed": "In ARC each card is a stage that depends on the one before it, so work cannot skip ahead to execution without observing, discovering and planning first.",
        "technical": "Fixture graphs use the arc.portfolio-graph/v1 schema: observe, discover, plan, execute, verify, reconcile, with approval_required only on execute (arc_cli/portfolio_graph.py)."}},
    {"id": "end-condition", "term": "End condition", "shared": True, "text": {
        "simple": "The sentence that says when the work is finished. It is protected, so it cannot quietly change.",
        "detailed": "ARC binds the objective into the plan's hash. If the plan or its input changes after submission, the run fails instead of finishing against a different goal.",
        "technical": "tick() recomputes digest([run, plan]) and the fixture digest at every stage; drift ends the run with 'plan or fixture drift'."}},
    {"id": "evaluation", "term": "Independent evaluation", "shared": True, "text": {
        "simple": "A separate check that the work really meets the goal, made by someone other than whoever did the work.",
        "detailed": "The verify stage checks the postcondition from the original input, not from the executor's own report. A successful exit code is transport evidence, not proof.",
        "technical": "verify(name, source, result) is a separate function from perform(); any exception while verifying counts as failure."}},
    {"id": "approval", "term": "Approval", "shared": True, "text": {
        "simple": "Your yes to one specific action. Change anything about the action and the yes no longer counts.",
        "detailed": "ARC asks before the execute stage and records which exact plan was approved. A changed request cannot inherit an earlier approval.",
        "technical": "Store.approve() requires the run to be awaiting approval and the plan hash to match exactly; policy.request_hash() binds command, arguments, requester, model and registry policy."}},
    {"id": "receipt", "term": "Receipt", "shared": True, "text": {
        "simple": "Proof of what actually happened: done, failed, or unknown.",
        "detailed": "ARC keeps receipts in an append-only chain. Each one includes the fingerprint of the one before it, so a quietly edited receipt breaks the chain.",
        "technical": "events(run, node, payload, previous, hash) with hash = sha256 of the canonical [run, node, payload, previous]; Store.evidence() rejects an invalid chain."}},
    {"id": "evidence", "term": "Evidence level", "shared": True, "text": {
        "simple": "How sure we are that a feature works: from “the code exists” up to “seen working for real”.",
        "technical": "Explore Mode uses: simulated, in the code, unit tested, built in CI, fixture run, live, planned. A fixture run is never counted as live."}},
    {"id": "simulated", "term": "Simulated", "shared": True, "text": {
        "simple": "Acted out with made-up data so you can see how something works. Nothing real happens."}},
    {"id": "authority", "term": "Authority", "shared": True, "text": {
        "simple": "The part that decides whether an action is allowed. It follows your rules, not the AI's opinion.",
        "detailed": "In ARC, identity, role, seat, effect, model sufficiency and approval are checked separately. A more capable model does not get more permission.",
        "technical": "arc_cli/policy.py: authorize() compares the command's effect with the role's max_effect and the model profile's ceiling before dispatch."}},
    {"id": "arc", "term": "ARC", "shared": True, "text": {
        "simple": "A separate server project that keeps long-running work going and can answer questions about the machines it looks after.",
        "detailed": "ARC is not a model, an operating-system replacement or a shell handed to an AI. Models come and go; the registry, policy, ledger and evidence stay."}},
    {"id": "netrunner", "term": "NetRunner", "shared": False, "text": {
        "simple": "A separate project: a voice-first assistant on your phone and desktop. It can read ARC's status but never asks ARC to run anything.",
        "technical": "NetRunner reads ARC through a read-only gateway (docs/NETRUNNER-GATEWAY.md). Neither project needs the other to work."}},
    {"id": "registry", "term": "Registry", "shared": False, "text": {
        "simple": "The list of every action ARC knows how to do, with what each one is allowed to change.",
        "technical": "arc_cli/registry.json; each command declares its effect, maturity and required authority."}},
    {"id": "effect", "term": "Effect", "shared": False, "text": {
        "simple": "How much an action can change: observe, record, mutate, consequential or destructive.",
        "detailed": "The higher the effect, the more authority and approval it needs. Observing stays open; destroying needs the strictest controls."}},
    {"id": "factory", "term": "Factory", "shared": False, "text": {
        "simple": "ARC's word for any ongoing operation (a build, an incident, a handoff) run through the same steps and judged by the same evidence."}},
    {"id": "artifact", "term": "Artifact", "shared": False, "text": {
        "simple": "A concrete thing ARC produced or acquired, such as a file or a build, kept with the evidence of where it came from.",
        "detailed": "Acquired artifacts start untrusted and quarantined. Downloading something never authorizes running it."}},
    {"id": "library", "term": "Library", "shared": False, "text": {
        "simple": "ARC's memory of what it knows and how sure it is, with where each fact came from and when.",
        "technical": "arc_cli/library.py: bitemporal assertions with provenance, confidence and freshness; see docs/LIBRARY-OF-ALEXANDRIA.md."}},
)

TERMS = {t["id"]: t for t in VOCABULARY}


def term(term_id: str) -> dict:
    if term_id not in TERMS:
        raise KeyError(f"no glossary term {term_id!r}")
    return TERMS[term_id]


PRINCIPLES = (
    ("Discoverability", "You can ask ARC what it can do, and it answers from its registry, not from guesswork."),
    ("Bounded agency", "Every action has a declared effect and a ceiling; a model cannot raise its own."),
    ("Evidence", "Work is finished when an independent check says so, not when a program exits."),
    ("Continuity", "Work survives a closed window or a lost model; it resumes from its last receipt."),
    ("Adaptability", "Models and providers can be replaced without losing the plan or its history."),
)

# Diagrams: canvas coordinates in a 760 x 420 box. Nodes are (id, label, sub, x, y).
ORCHESTRATION = {
    "nodes": (
        ("human", "Human command", "objectives and approval", 380, 40),
        ("captain", "Captain", "coordination", 380, 130),
        ("pilots", "Pilots", "planning and judgment", 180, 220),
        ("junior", "Junior", "context and continuity", 580, 220),
        ("registry", "Registry", "every known action", 380, 220),
        ("policy", "Policy", "identity, approval, locks", 380, 310),
        ("dispatcher", "Dispatcher", "runs authorized requests", 180, 390),
        ("ledger", "Ledger", "receipts and history", 580, 390),
        ("smith", "Smith", "independent inspection", 690, 130),
    ),
    "links": (("human", "captain"), ("captain", "pilots"), ("captain", "junior"), ("pilots", "registry"),
              ("junior", "registry"), ("registry", "policy"), ("policy", "dispatcher"), ("dispatcher", "ledger"),
              ("smith", "captain"), ("ledger", "junior")),
    "notes": {
        "human": {"simple": "You set the objective and you approve consequential actions. ARC never invents its own goals.",
                  "technical": "Human Command is the root of authority in docs/AUDIT-PLAN-EXECUTE.md."},
        "captain": {"simple": "Keeps the overall work coordinated: who is doing what, and what is blocked.",
                    "detailed": "The Captain is a role, not a particular model. Any sufficient model, or a person, can hold it."},
        "pilots": {"simple": "Plan the work and make judgment calls, within the authority they are given.",
                   "detailed": "Pilots propose plans; they do not get to approve them."},
        "junior": {"simple": "Keeps the context: what happened before, what is waiting, what was learned.",
                   "technical": "Junior is also a command view over the same registry (arc_cli/cli.py)."},
        "registry": {"simple": "The list of every action ARC can take. Agents choose from it; they cannot make up new commands.",
                     "technical": "arc_cli/registry.json, loaded by arc_cli/registry.py; the planner ranks registered commands against intent."},
        "policy": {"simple": "Checks every request against your rules before anything runs.",
                   "technical": "arc_cli/policy.py: governance, seat eligibility, effect ceilings and bound approval."},
        "dispatcher": {"simple": "Runs only requests that passed policy, through typed adapters rather than a raw shell.",
                       "technical": "arc_cli/runtime.py dispatches to typed provider adapters in arc_cli/adapters/."},
        "ledger": {"simple": "Writes down what actually happened, so the next agent (or person) can pick up exactly where work stopped.",
                   "technical": "Transactional state in arc_cli/state.py."},
        "smith": {"simple": "Inspects the system independently and reports findings to the Captain.",
                  "technical": "arc_cli/integrity.py."},
    },
}

LOOP = ("audit", "orient", "plan", "authorize", "execute", "verify", "maintain")
LOOP_NOTES = {
    "audit": "Find out what is actually there, from evidence rather than memory.",
    "orient": "Decide what matters now and what is blocked.",
    "plan": "Write a plan of record with an end condition.",
    "authorize": "Check the plan against policy, and ask a person where needed.",
    "execute": "Run only the authorized, registered actions.",
    "verify": "Check the outcome independently of whoever did the work.",
    "maintain": "Keep the result true over time, and feed what was learned back in.",
}

FACTORY_OUTCOMES = (
    ("verified", "Verified", "An independent check confirmed the intended state exists."),
    ("claimed", "Claimed, not verified", "Something reported success, but nothing has checked it yet."),
    ("failed", "Failed or blocked", "It did not happen, and ARC says why."),
    ("stalled", "Stalled", "No progress for too long. ARC surfaces it instead of waiting forever."),
)
FACTORY_KINDS = ("Operational work", "Incidents", "Builds", "Infrastructure", "Handoffs", "Receipts")

LIBRARY_CHAIN = (
    ("Objective", "What someone wants to achieve"),
    ("Operation", "The kind of work that achieves it"),
    ("Capability", "An ability ARC needs for that work"),
    ("Interface", "How the capability is called"),
    ("Recipe", "A known way to provide it"),
    ("Implementation", "A specific tool or provider"),
    ("Version", "An exact release of it"),
    ("Artifact", "The concrete file or build"),
    ("Assertions", "What is known about it, from where, and how sure"),
)

EFFECTS = (
    ("observe", "Observe", "Inspect without changing anything."),
    ("record", "Record", "Add a record to ARC's own history."),
    ("mutate", "Mutate", "Change something, within the scope you allowed."),
    ("consequential", "Consequential", "Needs an approval or confirmation first."),
    ("destructive", "Destructive", "Strictest controls: exact target, bound approval, a way to recover."),
)
# Who is acting autonomously, and the most they may change without a person. The first and last
# rows are the registry's "default" and "human" model profiles; tests check them.
ACTORS = (
    ("default", "An unknown model", "observe"),
    ("approved", "An approved local model", "mutate"),
    ("human", "A person", "destructive"),
)

# Requests a reader can try in the Tools chapter, matched to real registry commands.
# tests/test_explore.py checks each command id and effect against arc_cli/registry.json.
SAMPLE_REQUESTS = (
    ("What can you do?", "command.list"),
    ("Give me a picture of the whole system", "context.show"),
    ("Ask for approval before running a job", "approval.request"),
    ("Close this finding, with proof", "finding.close"),
    ("Restart the web service", "lifecycle.reboot"),
    ("Clean up old backups", "backup.prune"),
    ("Write me a poem about servers", None),
)
SAMPLE_COMMANDS = {
    "command.list": ("observe", "List every registered command"),
    "context.show": ("observe", "Bounded whole-box orientation packet"),
    "approval.request": ("record", "Create approval bound to a canonical command request"),
    "finding.close": ("mutate", "Close a finding with required evidence receipt"),
    "lifecycle.reboot": ("consequential", "Guarded host reboot or service restart"),
    "backup.prune": ("destructive", "Apply registered retention policy after recovery proof"),
}

CHAPTERS = (
    {"id": "tour", "kicker": "Start here", "title": "What ARC is", "intro": {
        "simple": "ARC keeps long-running work going for people and AI agents, safely. Intelligence is temporary. Operations are persistent.",
        "detailed": "AI models change, sessions end and windows close. ARC keeps the plan, the rules and the record of what happened, so work can continue with whichever model or person is available.",
        "technical": "The spine is a command registry, policy checks, session identity, dispatch, transactional state and provider adapters. ARC is not a foundation model, an operating-system replacement or a shell exposed to an LLM."}},
    {"id": "graph", "kicker": "Graph architecture", "title": "Follow a graph", "intro": {
        "simple": "Every piece of work is a graph of stages. Pick an example and step through it: ARC stops to ask before it changes anything, then checks the result itself.",
        "detailed": "The stages run in order and each depends on the last. Execution waits for approval of the exact plan; verification uses the original input, not the executor's word.",
        "technical": "These are the seven deterministic fixture graphs from arc_cli/portfolio_graph.py, run here in memory with its own perform() and verify() functions. No database, worker or network is involved."}},
    {"id": "orchestration", "kicker": "Orchestration", "title": "Who does what", "intro": {
        "simple": "ARC divides work into roles: one coordinates, some plan, one remembers, workers carry out bounded tasks, and an inspector checks independently.",
        "detailed": "Roles are seats that any sufficient model or person can hold. The loop they follow is audit, orient, plan, authorize, execute, verify, maintain.",
        "technical": "This is the logical architecture from docs/portfolio/ARCHITECTURE.md. Not every role is packaged as an independent service, and cross-agent handoffs still need end-to-end verification."}},
    {"id": "factories", "kicker": "Factories", "title": "Factory OS", "intro": {
        "simple": "Builds, incidents, infrastructure work and handoffs all go through the same steps and are judged by the same kinds of evidence.",
        "detailed": "ARC separates verified results from claims that nobody has checked, and from failed or stalled work. Missing data is never treated as healthy.",
        "technical": "See docs/FACTORY-OS.md and docs/FACTORY-DATA-PLANE.md. Projections expose compact views without raw logs or credentials."}},
    {"id": "tools", "kicker": "Tools", "title": "Tools and the registry", "intro": {
        "simple": "ARC's agents can only use actions from its registry. Each action says what it may change. There is no open shell for an AI to type into.",
        "detailed": "The planner matches what you ask for against registered commands. If no command fits, the honest answer is that ARC cannot do it yet.",
        "technical": "arc_cli/registry.json, arc_cli/planner.py and typed provider adapters. Try the effect ladder in the Governance chapter to see how each effect is gated."}},
    {"id": "artifacts", "kicker": "Artifacts", "title": "Artifacts and the Library", "intro": {
        "simple": "ARC remembers what it has and how sure it is about it: from a goal down to a specific file, with where each fact came from.",
        "detailed": "Anything acquired from outside starts untrusted and quarantined. A download, or a source's own claim, never authorizes running it.",
        "technical": "The Library of Alexandria (arc_cli/library.py) keeps bitemporal assertions with provenance, confidence decay and decision replay; acquisition and qualification are separate modules."}},
    {"id": "governance", "kicker": "Execution governance", "title": "Who may do what", "intro": {
        "simple": "Before anything runs, ARC checks who is asking, what the action could change, and whether a person has approved that exact action.",
        "detailed": "A more capable model does not get more permission. Change one detail of an approved request and the approval no longer counts.",
        "technical": "arc_cli/policy.py: EFFECT_ORDER, authorize() and request_hash(). The checks below use the fixture graph's real plan hashing on made-up requests."}},
    {"id": "verification", "kicker": "Verification", "title": "Receipts and proof", "intro": {
        "simple": "ARC writes a receipt for every step, chained together so a quietly edited receipt is caught. Then it says honestly what has and has not been proven.",
        "detailed": "A program reporting success is not proof the intended result exists. ARC checks the result itself, and this chapter shows what the project has verified so far.",
        "technical": "Receipts are an append-only SHA-256 chain (Store.evidence()). The status list mirrors the README's Capabilities and maturity table."}},
    {"id": "glossary", "kicker": "Reference", "title": "Glossary", "intro": {
        "simple": "Every word Explore Mode uses. Words marked “shared with NetRunner” mean exactly the same in both projects."}},
)
