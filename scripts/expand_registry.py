#!/usr/bin/env python3
"""Historical, auditable registry migration — DO NOT RE-RUN against the current registry.

This script was the original migration that added the whole-box surface manifest and
typed routes. The committed ``arc_cli/registry.json`` has since advanced to schema
``arc.registry/v3`` with additional commands, routes and classifications that this
migration does not reproduce. Re-running it would REGRESS the registry (revert the
schema to v2 and drop newer entries). It is retained only as a provenance record and
is not part of the build or CI. Edit ``arc_cli/registry.json`` directly, or add a new
forward migration.

It never discovers commands implicitly: every dynamic operation is still bounded by
registry roots, repositories, endpoints, argument contracts, and policy.
"""
from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "arc_cli" / "registry.json"


def command(id: str, path: str, summary: str, domain: str, *, provider: str = "process",
            argv: list[str] | None = None, operation: str | None = None,
            effect: str = "observe", maturity: str = "operational",
            surfaces: list[str] | None = None, roles: list[str] | None = None,
            seat: str | None = None, approval: str | None = None,
            evidence: str | None = None, arg_policy: dict | None = None,
            capture: bool = True, success_codes: list[int] | None = None,
            timeout: int | None = None, cwd: str | None = None) -> dict:
    row = {"id": id, "path": path, "summary": summary, "domain": domain,
           "provider": provider, "effect": effect, "s_level": "S0",
           "maturity": maturity, "surfaces": surfaces or ["arc"]}
    if argv is not None: row["argv"] = argv
    if operation is not None: row["operation"] = operation
    if roles is not None: row["seats"] = roles
    if seat is not None: row["role"] = seat
    if approval is not None: row["approval"] = approval
    if evidence is not None: row["evidence"] = evidence
    if arg_policy is not None: row["arg_policy"] = arg_policy
    if capture: row["capture"] = True
    if success_codes is not None: row["success_codes"] = success_codes
    if timeout is not None: row["timeout"] = timeout
    if cwd is not None: row["cwd"] = cwd
    return row


NAME = r"[A-Za-z0-9_.@:-]+"
REL = r"[A-Za-z0-9_./@:+-]+"
ID = r"[a-z0-9][a-z0-9_.-]*"
MUTATE = {"roles": ["command", "pilot", "copilot", "worker"],
          "evidence": "postcondition-state"}
CONSEQUENTIAL = {"roles": ["command", "pilot"], "approval": "typed-target-confirmation",
                 "evidence": "postcondition-state"}
DESTRUCTIVE = {"roles": ["command", "pilot"], "approval": "target-and-recovery-confirmation",
               "evidence": "postcondition-state"}


COMMANDS = [
    command("model.list", "model list", "List Junior's approved local engines and installed state", "junior",
            argv=["{jr_legacy}", "models", "catalog"], surfaces=["both"]),
    command("surface.list", "surface list", "List every whole-box computational surface class", "system",
            provider="builtin", operation="surface.list"),
    command("surface.show", "surface show", "Show one surface, its routes, inventory, and classification", "system",
            provider="builtin", operation="surface.show", arg_policy={"min": 1, "max": 1, "patterns": [ID]}),
    command("surface.audit", "surface audit", "Run zero-unclassified live asset and route coverage audit", "system",
            provider="builtin", operation="surface.audit", timeout=30),
    command("root.list", "root list", "List allowlisted filesystem roots and access boundaries", "filesystem",
            provider="builtin", operation="root.list"),
    command("file.list", "file list", "List a bounded path inside a registered root", "filesystem",
            provider="builtin", operation="file.list", arg_policy={"min": 1, "max": 2, "patterns": [ID, REL]}),
    command("file.show", "file show", "Read a bounded non-secret text file inside a registered root", "filesystem",
            provider="builtin", operation="file.show", arg_policy={"min": 2, "max": 2, "patterns": [ID, REL]}),
    command("file.search", "file search", "Search bounded text under a registered root", "filesystem",
            provider="builtin", operation="file.search", arg_policy={"min": 2, "max": 3,
            "patterns": [ID, r"[^\x00-\x1f]{1,160}", REL]}),
    command("file.hash", "file hash", "Hash a bounded file inside a registered root", "filesystem",
            provider="builtin", operation="file.hash", arg_policy={"min": 2, "max": 2, "patterns": [ID, REL]}),

    command("repo.list", "repo list", "List every registered source repository", "product",
            provider="builtin", operation="repo.list"),
    command("repo.status", "repo status", "Show branch and working-tree state for a registered repository", "product",
            provider="builtin", operation="repo.status", arg_policy={"min": 1, "max": 1, "patterns": [ID]}),
    command("repo.diff", "repo diff", "Show bounded uncommitted diff for a registered repository", "product",
            provider="builtin", operation="repo.diff", arg_policy={"min": 1, "max": 1, "patterns": [ID]}),
    command("repo.log", "repo log", "Show recent commit history for a registered repository", "product",
            provider="builtin", operation="repo.log", arg_policy={"min": 1, "max": 1, "patterns": [ID]}),
    command("repo.task.list", "repo task list", "Enumerate package tasks without executing package script text", "product",
            provider="builtin", operation="repo.task.list", arg_policy={"min": 1, "max": 1, "patterns": [ID]}),
    command("repo.task.check", "repo task check", "Run a registered verification/build task from a managed manifest", "product",
            provider="builtin", operation="repo.task.check", effect="mutate", timeout=3600,
            arg_policy={"min": 3, "max": 3, "patterns": [ID, REL, r"(?:test|lint|typecheck|type-check|format:check|build|build:check|claims:check|tier-claims:check|verify:[A-Za-z0-9_.:-]+|seo:canary|tier:audit)"]}, **MUTATE),
    command("repo.task.run", "repo task run", "Run any exact task from a registered package manifest with approval", "product",
            provider="builtin", operation="repo.task.run", effect="consequential", timeout=3600,
            arg_policy={"min": 3, "max": 3, "patterns": [ID, REL, r"[A-Za-z0-9_.:-]+"]}, **CONSEQUENTIAL),

    command("endpoint.list", "endpoint list", "List registered local and remote service endpoints", "network",
            provider="builtin", operation="endpoint.list"),
    command("endpoint.probe", "endpoint probe", "Probe one allowlisted endpoint with bounded I/O", "network",
            provider="builtin", operation="endpoint.probe", arg_policy={"min": 1, "max": 1, "patterns": [ID]}),
    command("internet.audit", "internet audit", "Audit Junior's public read-only internet policy and limits", "internet",
            argv=["python3", "{junior}/internet/internet.py", "audit"], surfaces=["both"]),
    command("company.audit", "company audit", "Audit unified-company ontology, authority, lifecycle, growth, and persistence invariants", "company",
            argv=["python3", "{junior}/company/runtime.py", "audit"], surfaces=["both"]),
    command("company.doctrine", "company doctrine", "Show ARC company identity, human boundary, and persistence doctrine", "company",
            argv=["python3", "{junior}/company/runtime.py", "doctrine"], surfaces=["both"]),
    command("company.objects", "company objects", "List canonical company manifold object and relationship types", "company",
            argv=["python3", "{junior}/company/runtime.py", "objects"], surfaces=["both"]),
    command("company.automation", "company automation", "Show the four automation classes and external commitment boundary", "company",
            argv=["python3", "{junior}/company/runtime.py", "automation"], surfaces=["both"]),
    command("company.lifecycles", "company lifecycles", "Show artifact, email, decision, and work state machines", "company",
            argv=["python3", "{junior}/company/runtime.py", "lifecycles"], surfaces=["both"]),
    command("company.growth", "company growth", "Show bounded durable-growth objective and froth compression policy", "company",
            argv=["python3", "{junior}/company/runtime.py", "growth"], surfaces=["both"]),
    command("company.projections", "company projections", "Show company views and their external execution surfaces", "company",
            argv=["python3", "{junior}/company/runtime.py", "projections"], surfaces=["both"]),
    command("company.decision-template", "company decision-template", "Emit a schema-valid first-class company decision template", "company",
            argv=["python3", "{junior}/company/runtime.py", "decision-template"], surfaces=["both"]),
    command("internet.search", "internet search", "Discover public web results through a bounded search provider", "internet",
            argv=["python3", "{junior}/internet/internet.py", "search"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 2, "patterns": [r"[^\x00-\x1f]{1,500}", r"(?:general|wikipedia|crossref|openalex|github)"]}),
    command("internet.research", "internet research", "Search all configured discovery providers for corroborating sources", "internet",
            argv=["python3", "{junior}/internet/internet.py", "research"], surfaces=["both"], timeout=180,
            arg_policy={"min": 1, "max": 1, "patterns": [r"[^\x00-\x1f]{1,500}"]}),
    command("internet.fetch", "internet fetch", "Fetch and extract one bounded public HTTP document", "internet",
            argv=["python3", "{junior}/internet/internet.py", "fetch"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.head", "internet head", "Read bounded public HTTP response metadata without a body", "internet",
            argv=["python3", "{junior}/internet/internet.py", "head"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.links", "internet links", "Extract normalized links from one public HTML page", "internet",
            argv=["python3", "{junior}/internet/internet.py", "links"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.robots", "internet robots", "Inspect a public site's robots directives and sitemaps", "internet",
            argv=["python3", "{junior}/internet/internet.py", "robots"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.sitemap", "internet sitemap", "Parse a bounded public XML sitemap", "internet",
            argv=["python3", "{junior}/internet/internet.py", "sitemap"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.feed", "internet feed", "Parse a bounded RSS or Atom feed", "internet",
            argv=["python3", "{junior}/internet/internet.py", "feed"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.api", "internet api", "Read one bounded public JSON API endpoint", "internet",
            argv=["python3", "{junior}/internet/internet.py", "api"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.document", "internet document", "Extract bounded text from a public HTML, text, JSON, XML, or PDF document", "internet",
            argv=["python3", "{junior}/internet/internet.py", "document"], surfaces=["both"], timeout=90,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.archive", "internet archive", "Find bounded public Internet Archive captures for a URL", "internet",
            argv=["python3", "{junior}/internet/internet.py", "archive"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("internet.dns", "internet dns", "Resolve a hostname while rejecting non-public answers", "internet",
            argv=["python3", "{junior}/internet/internet.py", "dns"], surfaces=["both"], timeout=30,
            arg_policy={"min": 1, "max": 1, "patterns": [r"[A-Za-z0-9.-]{1,253}"]}),
    command("internet.git", "internet git", "Inspect public Git refs without cloning or authenticating", "internet",
            argv=["python3", "{junior}/internet/internet.py", "git"], surfaces=["both"], timeout=60,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.status", "browser status", "Show live Browserless Chromium and Selenium Grid state", "browser",
            argv=["{junior}/browser/browser-server.js", "status"], surfaces=["both"], timeout=30),
    command("browser.audit", "browser audit", "Audit Junior's ephemeral public read-only browser policy", "browser",
            argv=["{junior}/browser/browser-server.js", "audit"], surfaces=["both"]),
    command("browser.devices", "browser devices", "List installed Playwright device-emulation profiles", "browser",
            argv=["{junior}/browser/browser-server.js", "devices"], surfaces=["both"]),
    command("browser.artifacts", "browser artifacts", "List governed browser PNG/PDF artifacts with size and digest", "browser",
            argv=["{junior}/browser/browser-server.js", "artifacts"], surfaces=["both"]),
    command("browser.metrics", "browser metrics", "Summarize browser operation success, failure, and latency receipts", "browser",
            argv=["{junior}/browser/browser-server.js", "metrics"], surfaces=["both"]),
    command("browser.session", "browser session", "Open one bounded ephemeral public read-only browser session", "browser",
            argv=["{junior}/browser/browser-server.js", "inspect"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.inspect", "browser inspect", "Render and inspect content, semantics, forms, performance, console, and network", "browser",
            argv=["{junior}/browser/browser-server.js", "inspect"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.content", "browser content", "Return bounded JavaScript-rendered HTML and visible text", "browser",
            argv=["{junior}/browser/browser-server.js", "content"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.links", "browser links", "Extract bounded links from the rendered page graph", "browser",
            argv=["{junior}/browser/browser-server.js", "links"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.metadata", "browser metadata", "Extract title, canonical, robots, Open Graph, JSON-LD, and headings", "browser",
            argv=["{junior}/browser/browser-server.js", "metadata"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.accessibility", "browser accessibility", "Extract bounded roles, labels, controls, landmarks, and form shapes", "browser",
            argv=["{junior}/browser/browser-server.js", "accessibility"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.network", "browser network", "Capture bounded request, response, failure, and policy-block metadata", "browser",
            argv=["{junior}/browser/browser-server.js", "network"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.console", "browser console", "Capture bounded page console and JavaScript error evidence", "browser",
            argv=["{junior}/browser/browser-server.js", "console"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.performance", "browser performance", "Measure rendered navigation, load, resource count, and transfer size", "browser",
            argv=["{junior}/browser/browser-server.js", "performance"], surfaces=["both"], timeout=120,
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.extract", "browser extract", "Extract bounded rendered elements using one CSS selector", "browser",
            argv=["{junior}/browser/browser-server.js", "extract"], surfaces=["both"], timeout=120,
            arg_policy={"min": 2, "max": 2, "patterns": [r"https?://[^\x00-\x20]{1,2048}", r"[^\x00-\x1f]{1,500}"]}),
    command("browser.selector-test", "browser selector-test", "Assert that one CSS selector exists in a rendered public page", "browser",
            argv=["{junior}/browser/browser-server.js", "test"], surfaces=["both"], timeout=120,
            arg_policy={"min": 2, "max": 2, "patterns": [r"https?://[^\x00-\x20]{1,2048}", r"[^\x00-\x1f]{1,500}"]}),
    command("browser.emulate", "browser emulate", "Inspect a public page through one installed mobile or desktop device profile", "browser",
            argv=["{junior}/browser/browser-server.js", "emulate"], surfaces=["both"], timeout=120,
            arg_policy={"min": 2, "max": 2, "patterns": [r"https?://[^\x00-\x20]{1,2048}", r"[^\x00-\x1f]{1,120}"]}),
    command("browser.screenshot", "browser screenshot", "Capture a bounded full-page PNG into the governed artifact store", "browser",
            argv=["{junior}/browser/browser-server.js", "screenshot"], surfaces=["both"], timeout=120,
            effect="record", evidence="browser-artifact-receipt",
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.pdf", "browser pdf", "Render a bounded public page PDF into the governed artifact store", "browser",
            argv=["{junior}/browser/browser-server.js", "pdf"], surfaces=["both"], timeout=120,
            effect="record", evidence="browser-artifact-receipt",
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("browser.snapshot", "browser snapshot", "Capture rendered evidence, performance, network, and PNG in one receipt", "browser",
            argv=["{junior}/browser/browser-server.js", "snapshot"], surfaces=["both"], timeout=120,
            effect="record", evidence="browser-snapshot-receipt",
            arg_policy={"min": 1, "max": 1, "patterns": [r"https?://[^\x00-\x20]{1,2048}"]}),
    command("scheduler.cron", "scheduler cron-list", "List system and user cron definitions without editing them", "system",
            provider="builtin", operation="scheduler.cron"),

    command("unit.list", "unit list", "List all systemd unit files or one registered unit type", "system",
            argv=["systemctl", "list-unit-files", "--no-pager", "--no-legend"],
            arg_policy={"min": 0, "max": 1, "patterns": [r"(?:service|timer|socket|path|mount|automount|target)"]}),
    command("unit.show", "unit show", "Show typed systemd properties for any unit class", "system",
            argv=["systemctl", "show"], arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("unit.logs", "unit logs", "Show bounded journal records for any systemd unit class", "system",
            argv=["journalctl", "-u"], arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, timeout=30),
]

for action in ("start", "stop", "restart", "enable", "disable", "mask", "unmask"):
    COMMANDS.append(command(f"unit.{action}", f"unit {action}", f"{action.title()} any validated systemd unit",
        "system", argv=["sudo", "-n", "systemctl", action], effect="mutate", maturity="experimental",
        arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **MUTATE))

COMMANDS += [
    command("image.list", "image list", "List Docker images", "compute", argv=["docker", "image", "ls"]),
    command("image.show", "image show", "Inspect a Docker image", "compute", argv=["docker", "image", "inspect"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("image.history", "image history", "Show Docker image layer history", "compute", argv=["docker", "image", "history"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("image.pull", "image pull", "Pull a named Docker image", "compute", argv=["docker", "image", "pull"],
            effect="consequential", maturity="experimental", timeout=1800,
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **CONSEQUENTIAL),
    command("image.remove", "image remove", "Remove an exact Docker image reference", "compute", argv=["docker", "image", "rm"],
            effect="destructive", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **DESTRUCTIVE),
    command("volume.list", "volume list", "List Docker volumes", "storage", argv=["docker", "volume", "ls"]),
    command("volume.show", "volume show", "Inspect a Docker volume", "storage", argv=["docker", "volume", "inspect"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("volume.create", "volume create", "Create a named Docker volume", "storage", argv=["docker", "volume", "create"],
            effect="mutate", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **MUTATE),
    command("volume.remove", "volume remove", "Remove an exact Docker volume", "storage", argv=["docker", "volume", "rm"],
            effect="destructive", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **DESTRUCTIVE),
    command("docker.network.list", "docker-network list", "List Docker networks", "network", argv=["docker", "network", "ls"]),
    command("docker.network.show", "docker-network show", "Inspect a Docker network", "network", argv=["docker", "network", "inspect"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("docker.network.create", "docker-network create", "Create a named Docker network", "network", argv=["docker", "network", "create"],
            effect="mutate", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **MUTATE),
    command("docker.network.remove", "docker-network remove", "Remove an exact Docker network", "network", argv=["docker", "network", "rm"],
            effect="destructive", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **DESTRUCTIVE),

    command("podman.status", "podman status", "Show Podman engine information", "compute", argv=["podman", "info"], success_codes=[0, 125]),
    command("podman.container.list", "podman container-list", "List Podman containers", "compute", argv=["podman", "ps", "-a"], success_codes=[0, 125]),
    command("podman.image.list", "podman image-list", "List Podman images", "compute", argv=["podman", "image", "ls"], success_codes=[0, 125]),
    command("podman.volume.list", "podman volume-list", "List Podman volumes", "storage", argv=["podman", "volume", "ls"], success_codes=[0, 125]),
    command("podman.network.list", "podman network-list", "List Podman networks", "network", argv=["podman", "network", "ls"], success_codes=[0, 125]),
    command("lxc.status", "lxc status", "Show Linux Containers bootstrap and runtime availability without installing it", "compute",
            provider="builtin", operation="lxc.status"),
    command("lxc.list", "lxc list", "List LXD instances", "compute", argv=["/snap/bin/lxc", "list", "--format", "compact"], success_codes=[0,1]),
    command("lxc.show", "lxc show", "Show one LXD instance", "compute", argv=["/snap/bin/lxc", "info"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, success_codes=[0,1]),
    command("lxc.images", "lxc images", "List cached LXD images", "compute", argv=["/snap/bin/lxc", "image", "list"], success_codes=[0,1]),
    command("lxc.start", "lxc start", "Start one LXD instance", "compute", argv=["/snap/bin/lxc", "start"],
            effect="mutate", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **MUTATE),
    command("lxc.stop", "lxc stop", "Stop one LXD instance", "compute", argv=["/snap/bin/lxc", "stop"],
            effect="mutate", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **MUTATE),
    command("lxc.remove", "lxc remove", "Delete one exact stopped LXD instance", "compute", argv=["/snap/bin/lxc", "delete"],
            effect="destructive", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **DESTRUCTIVE),
    command("kubernetes.status", "kubernetes status", "Show Kubernetes client and current cluster reachability", "compute", argv=["kubectl", "cluster-info"], success_codes=[0,1]),
    command("kubernetes.namespaces", "kubernetes namespaces", "List namespaces in the current Kubernetes context", "compute", argv=["kubectl", "get", "namespaces"], success_codes=[0,1]),
    command("kubernetes.resources", "kubernetes resources", "List one allowlisted Kubernetes resource kind", "compute", argv=["kubectl", "get"],
            arg_policy={"min": 1, "max": 1, "patterns": [r"(?:pods|deployments|services|jobs|cronjobs|nodes|persistentvolumes|persistentvolumeclaims)"]}, success_codes=[0,1]),
    command("helm.list", "helm list", "List Helm releases across namespaces", "compute", argv=["helm", "list", "--all-namespaces"], success_codes=[0,1]),

    command("model.status", "model status", "Show local model runtime processes", "model", argv=["ollama", "ps"]),
    command("model.show", "model show", "Inspect one installed local model", "model", argv=["ollama", "show"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("model.pull", "model pull", "Pull an approved catalog model into the local runtime", "model",
            argv=["python3", "{junior}/models/router.py", "pull"],
            effect="consequential", maturity="experimental", timeout=7200,
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **CONSEQUENTIAL),
    command("model.unload", "model unload", "Unload a named model from memory", "model", argv=["ollama", "stop"],
            effect="mutate", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **MUTATE),
    command("model.remove", "model remove", "Remove an exact local model", "model", argv=["ollama", "rm"],
            effect="destructive", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **DESTRUCTIVE),
    command("model.catalog", "model catalog", "Show Junior's approved local cognitive-engine library", "model",
            argv=["python3", "{junior}/models/router.py", "catalog"], surfaces=["both"]),
    command("model.route", "model route", "Explain Junior's priority-aware local model selection", "model",
            argv=["python3", "{junior}/models/router.py", "route"], surfaces=["both"],
            arg_policy={"min": 1, "max": 3, "patterns": [r"[^\x00-\x1f]{1,1000}", r"P[0-3]", ID]}),
    command("model.audit", "model audit", "Validate catalog, runtime, task coverage, and CLI-domain routing", "model",
            argv=["python3", "{junior}/models/router.py", "audit"], surfaces=["both"]),
    command("model.pull-plan", "model pull-plan", "List approved missing local models and governed pull commands", "model",
            argv=["python3", "{junior}/models/router.py", "pull-plan"], surfaces=["both"]),
    command("model.tools", "model tools", "Map the full command spine into Junior cognitive task classes", "model",
            argv=["python3", "{junior}/models/router.py", "tools"], surfaces=["both"]),
    command("model.metrics", "model metrics", "Show per-model local reliability and latency feedback", "model",
            argv=["python3", "{junior}/models/router.py", "metrics"], surfaces=["both"]),
    command("model.vision", "model vision", "Inspect one bounded local image with Junior's routed vision fleet", "model",
            argv=["python3", "{junior}/models/router.py", "vision"], surfaces=["both"], timeout=900,
            arg_policy={"min": 2, "max": 3, "patterns": [REL, r"[^\x00-\x1f]{1,1000}", r"P[0-3]"]}),

    command("module.list", "module list", "List loaded kernel modules", "system", argv=["lsmod"]),
    command("module.show", "module show", "Show one kernel module contract", "system", argv=["modinfo"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("module.load", "module load", "Load a named kernel module", "system", argv=["sudo", "-n", "modprobe"],
            effect="consequential", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **CONSEQUENTIAL),
    command("module.unload", "module unload", "Unload a named kernel module", "system", argv=["sudo", "-n", "modprobe", "-r"],
            effect="consequential", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [NAME]}, **CONSEQUENTIAL),
    command("sysctl.list", "sysctl list", "List active kernel parameter values", "system", argv=["sysctl", "-a"], success_codes=[0,1]),
    command("sysctl.show", "sysctl show", "Show one active kernel parameter", "system", argv=["sysctl"],
            arg_policy={"min": 1, "max": 1, "patterns": [r"[A-Za-z0-9_.-]+"]}),
    command("sysctl.set", "sysctl set", "Set one exact kernel parameter assignment", "system", argv=["sudo", "-n", "sysctl", "-w"],
            effect="consequential", maturity="experimental", arg_policy={"min": 1, "max": 1, "patterns": [r"[A-Za-z0-9_.-]+=[A-Za-z0-9_./,: -]+"]}, **CONSEQUENTIAL),
    command("group.list", "group list", "List local groups without password material", "identity", argv=["getent", "group"]),
    command("group.show", "group show", "Show one local group", "identity", argv=["getent", "group"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
    command("snap.list", "snap list", "List installed snap packages", "system", argv=["snap", "list"]),
    command("snap.show", "snap show", "Show snap package metadata", "system", argv=["snap", "info"],
            arg_policy={"min": 1, "max": 1, "patterns": [NAME]}),
]

# Every managed legacy executable that was not already a provider gets an explicit route.
COMMANDS += [
    command("fleet.beacon", "fleet beacon", "Run the fleet reachability beacon", "fleet", argv=["{arc_bin}/arc-beacon"]),
    command("work.intake", "work intake", "Show open work awaiting planning intake", "work", argv=["{arc_bin}/arc-intake"]),
    command("system.log", "system log", "Append a governed Arc journal event", "system", argv=["{arc_bin}/arc-log"], effect="record",
            arg_policy={"min": 2, "max": 3, "patterns": [NAME, NAME, r"[^\x00-\x1f]{1,400}"]}, evidence="journal-entry"),
    command("work.next", "work next", "Show the prioritized clustered execution queue", "work", argv=["{arc_bin}/arc-next"]),
    command("system.reboot.install", "system reboot-install", "Install Arc reboot-survival system services", "system",
            argv=["sudo", "-n", "bash", "{arc_bin}/arc-reboot-install.sh"], effect="consequential", maturity="experimental", **CONSEQUENTIAL),
    command("ticket.score", "ticket score", "Run Junior ticketing-precision benchmark", "audit", argv=["{arc_bin}/arc-ticket-score"]),
    command("junior.deck", "junior deck", "Open the Junior operations deck", "junior", argv=["{junior}/loop/jr-deck.py"], surfaces=["both"], timeout=86400),
    command("junior.dojo.cycle", "junior dojo-cycle", "Run one bounded Junior Dojo improvement cycle", "junior", argv=["{junior}/dojo/dojo.sh"], effect="mutate", surfaces=["both"], timeout=7200, **MUTATE),
    command("junior.dojo.install", "junior dojo-install", "Install Junior Dojo cadence units", "junior", argv=["sudo", "-n", "bash", "{junior}/dojo/install-cadence.sh"], effect="consequential", maturity="experimental", surfaces=["both"], **CONSEQUENTIAL),
    command("junior.loop.install", "junior loop-install", "Install Junior main-loop cadence units", "junior", argv=["sudo", "-n", "bash", "{junior}/loop/install-loop.sh"], effect="consequential", maturity="experimental", surfaces=["both"], **CONSEQUENTIAL),
]

for gate in ("browser-server", "company-runtime", "department", "dojo", "focus", "internet", "j3", "j5", "j6", "j7", "j8", "j9", "jl", "jo", "jo59", "memory", "model-router", "orch", "seq"):
    COMMANDS.append(command(f"junior.gate.{gate}", f"junior gate {gate}",
        f"Run the registered Junior {gate} gate", "junior",
        argv=[f"{{junior}}/tests/{gate}-gate.sh"], effect="mutate", surfaces=["both"], timeout=3600, **MUTATE))


SURFACES = [
    ("host.kernel", ["system.inventory", "system.status"]),
    ("host.hardware", ["system.inventory", "storage.devices"]),
    ("host.process", ["process.list", "process.show", "process.signal"]),
    ("host.identity", ["user.list", "group.list", "identity.show"]),
    ("host.package", ["package.list", "package.install", "snap.list"]),
    ("host.module", ["module.list", "module.load", "module.unload"]),
    ("host.sysctl", ["sysctl.list", "sysctl.set"]),
    ("systemd.service", ["service.list", "service.status", "service.start", "service.stop"]),
    ("systemd.timer", ["timer.list", "timer.status", "unit.start", "unit.stop"]),
    ("systemd.socket", ["unit.list", "unit.show", "unit.start", "unit.stop"]),
    ("systemd.path", ["unit.list", "unit.show", "unit.start", "unit.stop"]),
    ("systemd.mount", ["unit.list", "unit.show", "unit.start", "unit.stop"]),
    ("systemd.automount", ["unit.list", "unit.show", "unit.start", "unit.stop"]),
    ("systemd.target", ["unit.list", "unit.show", "unit.start", "unit.stop"]),
    ("scheduler.cron", ["scheduler.cron"]),
    ("docker.stack", ["stack.list", "stack.status", "stack.deploy", "stack.remove"]),
    ("docker.service", ["swarm.service.list", "swarm.service.show", "swarm.service.scale"]),
    ("docker.container", ["container.list", "container.show", "container.start", "container.stop"]),
    ("docker.image", ["image.list", "image.show", "image.pull", "image.remove"]),
    ("docker.volume", ["volume.list", "volume.show", "volume.create", "volume.remove"]),
    ("docker.network", ["docker.network.list", "docker.network.show", "docker.network.create", "docker.network.remove"]),
    ("podman.engine", ["podman.status", "podman.container.list", "podman.image.list"]),
    ("libvirt.vm", ["vm.list", "vm.show", "vm.create", "vm.destroy"]),
    ("lxc.container", ["lxc.status", "lxc.list", "lxc.show", "lxc.start", "lxc.stop", "lxc.remove"]),
    ("kubernetes.cluster", ["kubernetes.status", "kubernetes.resources", "helm.list"]),
    ("model.runtime", ["model.list", "model.status", "model.catalog", "model.route", "model.audit",
                       "model.pull-plan", "model.tools", "model.metrics", "model.vision", "model.pull", "model.remove"]),
    ("filesystem.root", ["root.list", "file.list", "file.show", "file.search", "file.hash"]),
    ("storage.block", ["storage.devices", "storage.mounts", "storage.prepare", "storage.format"]),
    ("network.host", ["network.interfaces", "network.routes", "network.listeners", "network.firewall"]),
    ("network.vpn", ["vpn.status", "vpn.wireguard", "vpn.provision"]),
    ("network.endpoint", ["endpoint.list", "endpoint.probe"]),
    ("internet.research", ["internet.audit", "internet.search", "internet.research", "internet.fetch",
                           "internet.head", "internet.links", "internet.robots", "internet.sitemap",
                           "internet.feed", "internet.api", "internet.document", "internet.archive",
                           "internet.dns", "internet.git"]),
    ("company.runtime", ["company.audit", "company.doctrine", "company.objects", "company.automation",
                         "company.lifecycles", "company.growth", "company.projections", "company.decision-template"]),
    ("source.repository", ["repo.list", "repo.status", "repo.diff", "repo.log"]),
    ("source.task", ["repo.task.list", "repo.task.check", "repo.task.run"]),
    ("arc.provider", ["command.list", "surface.audit"]),
    ("junior.provider", ["junior.status", "junior.gate.department", "junior.loop.install"]),
    ("governance.seat", ["seat.list", "seat.acquire", "seat.release"]),
    ("governance.work", ["work.queue", "work.claim", "work.complete"]),
    ("governance.audit", ["audit.list", "request.list", "approval.list"]),
    ("cloud.aws", ["data.aws", "toolchain.status"]),
    ("database.service", ["database.status", "database.list", "database.query"]),
    ("observability.stack", ["observability.status", "observability.alerts", "observability.query"]),
    ("edge.routing", ["edge.status", "edge.routes", "edge.tls"]),
    ("artifact.registry", ["registry.status", "registry.images"]),
    ("messaging.service", ["messaging.status", "messaging.mail_queue", "messaging.mqtt_publish"]),
    ("browser.automation", ["browser.status", "browser.audit", "browser.devices", "browser.artifacts", "browser.metrics", "browser.session",
                            "browser.inspect", "browser.content", "browser.links", "browser.metadata",
                            "browser.accessibility", "browser.network", "browser.console", "browser.performance",
                            "browser.extract", "browser.selector-test", "browser.emulate", "browser.screenshot", "browser.pdf",
                            "browser.snapshot", "browser.test"]),
    ("mobile.automation", ["mobile.status", "mobile.test", "mobile.publish"]),
    ("library.local", ["library.status", "library.list", "library.sync"]),
    ("security.control", ["security.status", "security.scan", "security.quarantine"]),
    ("secret.broker", ["vault.list", "vault.store", "vault.rotate"]),
    ("backup.recovery", ["backup.status", "backup.run", "backup.restore"]),
    ("fleet.node", ["fleet.list", "fleet.beacon", "fleet.task"]),
    ("physical.pi", ["pi.images", "pi.fetch", "pi.flash"]),
    ("data.gateway", ["data.aws", "data.ga4", "data.gsc"]),
    ("product.framework", ["toolchain.status", "repo.task.list"]),
]


def main() -> None:
    data = json.loads(TARGET.read_text(encoding="utf-8"))
    data["schema"] = "arc.registry/v2"
    subsystems = {row["id"]: row for row in data.get("subsystems", [])}
    subsystems["company"] = {
        "id": "company",
        "summary": "Unified company identity, manifold ontology, automation authority, lifecycles, projections, and bounded growth",
        "domains": ["company"],
    }
    data["subsystems"] = list(subsystems.values())
    data["roots"] = [
        {"id": "arc-source", "path": "{home}/home-cloud/arc", "mode": "read", "deny": ["secrets", "*.key", "*.pem", ".env"]},
        {"id": "junior-source", "path": "{junior}", "mode": "read", "deny": [".venv", "secrets", "*.key", "*.pem", ".env"]},
        {"id": "product", "path": "{product}", "mode": "read", "deny": ["node_modules", ".env", "*.key", "*.pem"]},
        {"id": "specimen", "path": "{home}/home-cloud/fleet/apps/specimen-app", "mode": "read", "deny": ["node_modules", ".env", "*.key", "*.pem"]},
        {"id": "ops", "path": "{ops}", "mode": "read", "deny": ["secrets", ".env", "*.key", "*.pem"]},
        {"id": "arc-runtime", "path": "/srv/home-cloud/arc", "mode": "read", "deny": ["secrets", "*.key", "*.pem", "*.token"]},
        {"id": "junior-runtime", "path": "/srv/home-cloud/junior", "mode": "read", "deny": ["secrets", "*.key", "*.pem", "*.token"]},
    ]
    data["repositories"] = [
        {"id": "app", "root": "{product}", "manager": "pnpm"},
        {"id": "specimen-app", "root": "{home}/home-cloud/fleet/apps/specimen-app", "manager": "npm"},
    ]
    data["endpoints"] = [
        {"id": "ollama", "url": "http://127.0.0.1:11434/api/tags"},
        {"id": "junior", "url": "http://127.0.0.1:18000/health"},
        {"id": "traefik", "url": "http://127.0.0.1:8080/ping"},
        {"id": "prometheus", "url": "http://127.0.0.1:9090/-/healthy"},
        {"id": "grafana", "url": "http://127.0.0.1:3000/api/health"},
        {"id": "registry", "url": "http://127.0.0.1:5000/v2/"},
    ]
    data["managed_executables"] = [
        {"id": "arc-bin", "root": "{arc_bin}", "exclude": [], "policy": "route-required"},
        {"id": "junior", "root": "{junior}", "exclude": [".venv", ".git", "__pycache__"], "policy": "route-required"},
    ]
    data["executable_classifications"] = {
        "arc-bin:brief": {"class": "compatibility-shim", "route": "captain.brief"},
        "arc-bin:close": {"class": "compatibility-shim", "route": "finding.close"},
        "arc-bin:data": {"class": "compatibility-shim", "route": "data.aws"},
        "arc-bin:deck": {"class": "compatibility-shim", "route": "junior.deck"},
        "arc-bin:doctor": {"class": "compatibility-shim", "route": "system.doctor"},
        "arc-bin:growth": {"class": "compatibility-shim", "route": "growth.status"},
        "arc-bin:help": {"class": "compatibility-shim", "route": "command.list"},
        "arc-bin:logbook": {"class": "compatibility-shim", "route": "captain.log"},
        "arc-bin:next": {"class": "compatibility-shim", "route": "work.next"},
        "arc-bin:optimize": {"class": "compatibility-shim", "route": "cost.status"},
        "arc-bin:queue": {"class": "compatibility-shim", "route": "work.intake"},
        "arc-bin:seo": {"class": "compatibility-shim", "route": "seo.status"},
        "arc-bin:sitrep": {"class": "compatibility-shim", "route": "system.status"},
        "arc-bin:take": {"class": "compatibility-shim", "route": "seat.acquire"},
        "arc-bin:tokens": {"class": "compatibility-shim", "route": "token.status"},
        "junior:loop/junior-loop.sh": {"class": "managed-provider", "route": "loop.run"},
        "junior:tests/test-browser-server.js": {"class": "verification-provider", "route": "junior.gate.browser-server"},
        "junior:tests/test_company_runtime.py": {"class": "verification-provider", "route": "junior.gate.company-runtime"},
    }
    data["surface_classes"] = [
        {"id": sid, "routes": routes, "classification": "computational-surface"}
        for sid, routes in SURFACES
    ]
    by_id = {row["id"]: row for row in data["commands"]}
    for row in COMMANDS:
        by_id[row["id"]] = row
    # Preserve original command order and append new IDs deterministically.
    old_ids = [row["id"] for row in data["commands"]]
    data["commands"] = [by_id[id] for id in old_ids] + [row for row in COMMANDS if row["id"] not in old_ids]
    TARGET.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
