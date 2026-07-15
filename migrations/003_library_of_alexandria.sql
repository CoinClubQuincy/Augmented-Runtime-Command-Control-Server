-- arc.registry/v3 canonical operational-memory primitives.
-- LibraryStore applies this schema idempotently; this file is the offline migration receipt.
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
INSERT OR IGNORE INTO metadata VALUES('schema','arc.registry/v3');
INSERT OR IGNORE INTO metadata VALUES('revision','0');

CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,kind TEXT NOT NULL,
  entity_id TEXT,valid_from TEXT NOT NULL,valid_to TEXT,transaction_time TEXT NOT NULL,
  actor TEXT NOT NULL,request_hash TEXT NOT NULL,idempotency_key TEXT NOT NULL,
  lock_scope TEXT NOT NULL,fencing_token INTEGER NOT NULL,revision INTEGER NOT NULL,
  payload_json TEXT NOT NULL,previous_hash TEXT,event_hash TEXT UNIQUE NOT NULL,
  signature TEXT NOT NULL,signature_algorithm TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS idempotency(
  idempotency_key TEXT PRIMARY KEY,request_hash TEXT NOT NULL,operation TEXT NOT NULL,
  result_json TEXT NOT NULL,revision INTEGER NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS locks(
  scope TEXT PRIMARY KEY,fencing_token INTEGER NOT NULL,request_hash TEXT NOT NULL,
  actor TEXT NOT NULL,revision INTEGER NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entities(
  id TEXT PRIMARY KEY,entity_type TEXT NOT NULL,schema_version TEXT NOT NULL,
  payload_json TEXT NOT NULL,lifecycle TEXT NOT NULL,revision INTEGER NOT NULL,
  created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assertions(
  id TEXT PRIMARY KEY,subject_id TEXT NOT NULL,predicate TEXT NOT NULL,object_json TEXT NOT NULL,
  assertion_kind TEXT NOT NULL,source_id TEXT NOT NULL,source_type TEXT NOT NULL,
  acquisition_method TEXT NOT NULL,retrieval_receipt TEXT,actor TEXT NOT NULL,authority TEXT,
  valid_from TEXT NOT NULL,valid_to TEXT,transaction_time TEXT NOT NULL,evidence_json TEXT NOT NULL,
  content_digest TEXT NOT NULL,base_confidence REAL NOT NULL,volatility TEXT NOT NULL,
  jurisdiction TEXT,scope_json TEXT NOT NULL,expires_at TEXT,reassessment_policy TEXT,
  verification_state TEXT NOT NULL,supersedes TEXT,revokes TEXT,schema_version TEXT NOT NULL,
  signature TEXT NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assertion_links(
  from_id TEXT NOT NULL,to_id TEXT NOT NULL,kind TEXT NOT NULL,revision INTEGER NOT NULL,
  PRIMARY KEY(from_id,to_id,kind));
CREATE TABLE IF NOT EXISTS relations(
  id TEXT PRIMARY KEY,from_id TEXT NOT NULL,to_id TEXT NOT NULL,relation_type TEXT NOT NULL,
  constraints_json TEXT NOT NULL,evidence_json TEXT NOT NULL,confidence REAL NOT NULL,
  valid_from TEXT NOT NULL,valid_to TEXT,transaction_time TEXT NOT NULL,revision INTEGER NOT NULL);

CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT,'events are immutable'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT,'events are immutable'); END;
CREATE TRIGGER IF NOT EXISTS assertions_no_update BEFORE UPDATE ON assertions
BEGIN SELECT RAISE(ABORT,'assertions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS assertions_no_delete BEFORE DELETE ON assertions
BEGIN SELECT RAISE(ABORT,'assertions are immutable'); END;
