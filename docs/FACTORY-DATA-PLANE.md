# Factory OS Data Plane

The data plane is ARC's evidence layer.  It collects bounded, redacted,
read-only observations and projects them into the same Postgres object/event
graph used by plans, jobs, handoffs, receipts, and agents.

## Contract

Every source observation has a stable source ID, fetch time, state, permission
classification, bounded data, and an explicit error when unavailable.  Valid
states are `live`, `cached`, `stale`, `degraded`, and `unavailable`.  Missing
data is never interpreted as healthy.

Raw logs and credentials are not copied into ARC.  Logs remain in Loki,
CloudWatch, or the governed local log command; graph records store only
correlation metadata and evidence references.

## Initial supervised sources

| Source | What is collected | Authority |
| --- | --- | --- |
| `arc-ledger` | governed request/event, job, and agent counts | local read |
| `host` | bounded load and root-storage state | local read |
| `swarm` | service count and replica divergence | local read |
| `observability` | Prometheus, Loki, Grafana, Promtail service presence | local read |
| `aws-topology` | existing read-only topology snapshot and freshness | AWS snapshot |
| `github` | authentication/workflow metadata only | GitHub metadata |

Additional adapters must follow this contract, declare ownership and retention,
and be added to the collector registry before they may write graph data.

## Runtime

`arc-factory-graph.timer` runs the one-way projector.  It writes the compact
snapshot to `/srv/home-cloud/arc/data-plane.json`, projects objects/events into
`arc_factory`, and checkpoints `arc-data-plane` in `adapter_cursors`.

Operator commands:

```text
arc-spine data status
arc-spine data status aws-topology
systemctl status arc-factory-graph.timer
journalctl -u arc-factory-graph.service -n 50 --no-pager
```

## Local projection API

`arc-factory-projection.service` binds only to `127.0.0.1:8787`.  It requires
a valid short-lived ARC session bearer token.  It has no write routes and no
raw-log route.

* `GET /v1/snapshot` — compact source snapshot
* `GET /v1/events?limit=50` — bounded ARC event history
* `GET /v1/stream` — bounded SSE snapshot heartbeats

Mobile, tablet, and watch clients must use an authenticated product-facing
bridge that applies role checks and emits compact view models.  They must not
be directly network-routed to this service.

## Next adapters

Prometheus alerts/selected metrics, Loki correlation pointers, CloudWatch
events and alarms, GitHub webhooks/checks, CodeBuild/deploy state, Ansible
receipts, device beacons, and Junior/Pilot runtime events are added one adapter
at a time.  Each needs a cursor, idempotency key, freshness SLO, redaction
review, test fixture, and failure mode before activation.
