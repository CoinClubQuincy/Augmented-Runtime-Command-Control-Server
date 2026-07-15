# Canonical command map

This is the audited target namespace. The machine-readable registry is authoritative;
some leaves below remain planned and fail closed. Use `arc command list` for current
maturity and availability.

## Orientation and governance

```text
arc context [--role ...] [--json]
arc coverage status
arc transfer status
arc command {list|search|show|tree|validate}
arc identity {show|session issue|session revoke|permissions}
arc request list
arc seat {list|show|acquire|renew|release}
arc captain {brief|status|log|handoff}
arc msc {list|show|validate|register|update}
arc approval {list|show|approve|reject|expire}
arc intent plan <intent>
arc do <intent>
arc company {audit|doctrine|objects|automation|lifecycles|growth|projections|decision-template}
```

## Institutional work

```text
arc finding {list|show|create|triage|advance|close}
arc receipt {list|show|create|verify}
arc audit {list|show|open|note|link|close}
arc work {list|show|queue|propose|scope|approve|claim|check|verify|complete|handback}
arc plan {show|create|validate|activate|archive}
arc job {list|show|plan|run|approve|resume|retry|cancel|rollback|events}
```

## Junior

```text
jr status
jr ask <question>
jr chat
jr as <mode> <question>
jr trace <question>
jr focus <task>
jr state
jr board
jr finding ...
jr work {list|show|propose|check}
jr audit ...
jr intent {route|plan|submit}
jr job {list|show|events}
jr memory {show|search|consolidate}
jr corpus {status|sources|search|preflight|ingest|index|quarantine}
jr model {status|list|use|unload}
jr dojo {status|run|trend|grade}
jr loop {status|run|mode|initiative|history}
jr governor {status|queue|history}
jr arc command list --allowed
```

## Host and platform

```text
arc system {status|doctor|inventory|dependencies|hardware|events}
arc lifecycle {status|events|resume|reboot}
arc service {list|show|status|logs|start|stop|restart}
arc stack {list|show|status|deploy|remove}
arc container {list|show|logs|start|stop|exec}
arc network {status|interfaces|routes|listeners|firewall|probe}
arc vpn {status|peers|verify|provision}
arc storage {status|mounts|usage|health|prepare|format}
arc backup {status|snapshots|run|verify|restore|prune}
arc security {status|doctor|audit|scan|findings|quarantine}
arc vault {status|open|close|list|store|remove|rotate}
arc toolchain {status|list|show|doctor}
```

## Compute, testing, and devices

```text
arc vm {images|list|show|create|start|stop|ip|ssh|snapshot|destroy}
arc fleet {list|show|status|enroll|authorize|publish|verify|retire}
arc device {list|show|beacon|task|stop}
arc browser {status|start|stop|session|test|view}
arc mobile {status|emulator|metro|appium|test|publish}
arc test {list|run|status|history}
```

## Product and external data

```text
arc product {status|context|repo|build|lint|typecheck|test|gate|release|rollback}
arc data aws {logs|metrics|resources|cost}
arc data ga4 {summary|pages}
arc data gsc {summary|queries|pages}
arc growth {status|snapshot|history}
arc seo {status|targets|classify|history}
arc cost {status|targets|history|budget}
arc expansion {status|list|show|next|update}
arc experience {status|run|probe|history}
```

## Libraries and factory support

```text
arc library {status|list|sync|start|stop}
arc index {status|build|verify}
arc log {events|tail|record}
arc token {status|sessions|history}
arc feedback {status|run|lessons}
```

## Legacy compatibility examples

| Legacy | Canonical |
|---|---|
| `station` | `arc context` |
| `sitrep` / `arc-sitrep` | `arc system status` |
| `arc-seat status` | `arc seat list` |
| `queue` / `arc-intake` | `arc finding list --state open` |
| `next` / `arc-next` | `arc work queue --prioritized` |
| `arc-close` | `arc finding close` |
| `arc-work propose` | `arc work propose` |
| `arc-data aws logs` | `arc data aws logs` |
| `arc-vm list` | `arc vm list` |
| `jr orchestrate` | `jr intent submit` |
