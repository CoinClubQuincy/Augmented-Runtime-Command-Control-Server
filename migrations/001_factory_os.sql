-- ARC Factory OS durable work graph.  Apply only through the guarded schema
-- adapter; no product service receives direct write permission.
CREATE SCHEMA IF NOT EXISTS arc_factory;

CREATE TABLE IF NOT EXISTS arc_factory.objects (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  revision BIGINT NOT NULL DEFAULT 1,
  state TEXT NOT NULL,
  owner_id TEXT,
  responsible_seat TEXT,
  source TEXT NOT NULL,
  freshness TEXT NOT NULL DEFAULT 'live',
  data JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(kind, id)
);
CREATE INDEX IF NOT EXISTS objects_kind_state ON arc_factory.objects(kind, state);
CREATE INDEX IF NOT EXISTS objects_owner ON arc_factory.objects(owner_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS arc_factory.object_edges (
  from_id TEXT NOT NULL REFERENCES arc_factory.objects(id) ON DELETE CASCADE,
  to_id TEXT NOT NULL REFERENCES arc_factory.objects(id) ON DELETE CASCADE,
  relation TEXT NOT NULL,
  source TEXT NOT NULL,
  evidence_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(from_id, to_id, relation)
);

CREATE TABLE IF NOT EXISTS arc_factory.events (
  event_id BIGSERIAL PRIMARY KEY,
  event_key TEXT NOT NULL UNIQUE,
  object_id TEXT REFERENCES arc_factory.objects(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  request_id TEXT,
  idempotency_key TEXT,
  source TEXT NOT NULL,
  freshness TEXT NOT NULL DEFAULT 'live',
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  occurred_at TIMESTAMPTZ NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS events_object_time ON arc_factory.events(object_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS events_kind_time ON arc_factory.events(kind, occurred_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS events_idempotency ON arc_factory.events(source, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS arc_factory.receipts (
  id TEXT PRIMARY KEY,
  object_id TEXT REFERENCES arc_factory.objects(id) ON DELETE SET NULL,
  run_id TEXT,
  kind TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  request_hash TEXT,
  evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS receipts_object ON arc_factory.receipts(object_id, created_at DESC);

CREATE TABLE IF NOT EXISTS arc_factory.outbox (
  id BIGSERIAL PRIMARY KEY,
  event_id BIGINT NOT NULL REFERENCES arc_factory.events(event_id) ON DELETE CASCADE,
  topic TEXT NOT NULL,
  payload JSONB NOT NULL,
  available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at TIMESTAMPTZ,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS outbox_ready ON arc_factory.outbox(available_at) WHERE delivered_at IS NULL;

CREATE TABLE IF NOT EXISTS arc_factory.adapter_cursors (
  adapter TEXT PRIMARY KEY,
  cursor JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'idle',
  last_success_at TIMESTAMPTZ,
  last_error TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS arc_factory.runbook_runs (
  id TEXT PRIMARY KEY,
  runbook_id TEXT NOT NULL,
  state TEXT NOT NULL,
  checkpoint TEXT,
  actor_id TEXT NOT NULL,
  approval_id TEXT,
  budget JSONB NOT NULL DEFAULT '{}'::jsonb,
  rollback JSONB NOT NULL DEFAULT '{}'::jsonb,
  handoff JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

REVOKE ALL ON SCHEMA arc_factory FROM PUBLIC;
GRANT USAGE ON SCHEMA arc_factory TO home_cloud;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA arc_factory TO home_cloud;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA arc_factory TO home_cloud;
