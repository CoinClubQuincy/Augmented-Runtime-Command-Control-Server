-- Factory OS data-plane extensions.  Collectors are read-only and write only
-- redacted summaries into the graph; raw logs stay in their source systems.
CREATE TABLE IF NOT EXISTS arc_factory.source_snapshots (
  source_id TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL,
  state TEXT NOT NULL,
  freshness TEXT NOT NULL,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY(source_id, observed_at)
);
CREATE INDEX IF NOT EXISTS source_snapshots_recent ON arc_factory.source_snapshots(source_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS arc_factory.job_receipts (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,
  evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS job_receipts_job ON arc_factory.job_receipts(job_id, created_at DESC);
