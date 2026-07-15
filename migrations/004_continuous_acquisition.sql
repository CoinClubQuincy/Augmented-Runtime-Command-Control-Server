-- ARC Library v3 continuous acquisition projections.
-- Canonical history remains in signed events/assertions; these tables are rebuildable.
CREATE TABLE IF NOT EXISTS acquisition_sources(
  id TEXT PRIMARY KEY,payload_json TEXT NOT NULL,enabled INTEGER NOT NULL,
  last_polled_at TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS acquisition_jobs(
  id TEXT PRIMARY KEY,source_id TEXT NOT NULL,url TEXT NOT NULL,expected_digest TEXT,
  category TEXT NOT NULL,max_bytes INTEGER NOT NULL,media_type TEXT,license TEXT NOT NULL,
  state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,not_before TEXT,
  artifact_id TEXT,content_digest TEXT,bytes INTEGER,disposition TEXT,error TEXT,
  created_at TEXT NOT NULL,updated_at TEXT NOT NULL,revision INTEGER NOT NULL,
  UNIQUE(source_id,url,expected_digest));
CREATE INDEX IF NOT EXISTS acquisition_job_state_idx
  ON acquisition_jobs(state,not_before,created_at);
CREATE TABLE IF NOT EXISTS acquisition_receipts(
  id TEXT PRIMARY KEY,job_id TEXT NOT NULL,state TEXT NOT NULL,receipt_json TEXT NOT NULL,
  created_at TEXT NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS acquisition_discoveries(
  id TEXT PRIMARY KEY,source_id TEXT NOT NULL,item_key TEXT NOT NULL,url TEXT,
  state TEXT NOT NULL,risk_json TEXT NOT NULL,metadata_json TEXT NOT NULL,
  discovered_at TEXT NOT NULL,revision INTEGER NOT NULL,UNIQUE(source_id,item_key));
CREATE TRIGGER IF NOT EXISTS acquisition_receipts_no_update
  BEFORE UPDATE ON acquisition_receipts BEGIN SELECT RAISE(ABORT,'acquisition receipts are immutable'); END;
CREATE TRIGGER IF NOT EXISTS acquisition_receipts_no_delete
  BEFORE DELETE ON acquisition_receipts BEGIN SELECT RAISE(ABORT,'acquisition receipts are immutable'); END;
CREATE TRIGGER IF NOT EXISTS acquisition_discoveries_no_update
  BEFORE UPDATE ON acquisition_discoveries BEGIN SELECT RAISE(ABORT,'acquisition discoveries are immutable'); END;
CREATE TRIGGER IF NOT EXISTS acquisition_discoveries_no_delete
  BEFORE DELETE ON acquisition_discoveries BEGIN SELECT RAISE(ABORT,'acquisition discoveries are immutable'); END;
