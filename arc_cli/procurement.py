"""Local procurement preparation; no external dispatch or inferred authority.

Inputs must be normalized by authorized acquisition and evidence services. This
module does not certify source completeness or authenticate upstream assertions.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def timestamp(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('offset-aware timestamp required')
    return dt.astimezone(timezone.utc)


def match(actual: Any, operator: str, expected: Any) -> bool:
    if operator == 'eq':
        return canonical(actual) == canonical(expected)
    if operator == 'gte':
        return type(actual) in (int, float) and type(expected) in (int, float) and actual >= expected
    if operator == 'contains':
        return isinstance(actual, list) and any(canonical(x) == canonical(expected) for x in actual)
    raise ValueError('unsupported predicate')


class ProcurementStore:
    """Persistent, tenant-scoped local preparation state. Never submits anything."""

    def __init__(self, path: str | Path):
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS procurement_sources (
            source TEXT PRIMARY KEY, locator TEXT NOT NULL, last_run TEXT NOT NULL,
            coverage TEXT NOT NULL CHECK(coverage IN ('partial','complete','failed')));
        CREATE TABLE IF NOT EXISTS procurement_complete_observations (
            source TEXT PRIMARY KEY, observed_at TEXT NOT NULL,
            FOREIGN KEY(source) REFERENCES procurement_sources(source));
        INSERT OR IGNORE INTO procurement_complete_observations(source,observed_at)
            SELECT source,last_run FROM procurement_sources WHERE coverage='complete';
        CREATE TABLE IF NOT EXISTS procurement_opportunities (
            source TEXT, external_id TEXT, revision TEXT, payload TEXT NOT NULL,
            observed_at TEXT NOT NULL, PRIMARY KEY(source,external_id,revision));
        CREATE TABLE IF NOT EXISTS procurement_heads (
            source TEXT, external_id TEXT, revision TEXT NOT NULL, observed_at TEXT NOT NULL,
            PRIMARY KEY(source,external_id), FOREIGN KEY(source,external_id,revision)
            REFERENCES procurement_opportunities(source,external_id,revision));
        CREATE TABLE IF NOT EXISTS procurement_claims (
            tenant TEXT, claim_key TEXT, payload TEXT NOT NULL, PRIMARY KEY(tenant,claim_key));
        CREATE TABLE IF NOT EXISTS procurement_drafts (
            tenant TEXT, source TEXT, external_id TEXT, revision TEXT, fingerprint TEXT,
            payload TEXT NOT NULL, PRIMARY KEY(tenant,source,external_id,revision,fingerprint));
        ''')

    def close(self):
        self.db.close()

    @staticmethod
    def _identity(*values):
        if any(not isinstance(v, str) or not v.strip() for v in values):
            raise ValueError('nonempty identity required')

    @staticmethod
    def _locator(value):
        p = urlparse(value)
        if p.scheme != 'https' or not p.hostname or p.username or p.password:
            raise ValueError('HTTPS source locator required')

    def ingest(self, source: str, locator: str, records: list[dict], observed_at: str, coverage='partial'):
        """Atomic ingestion of already acquired records; never infer deletions from a partial feed."""
        self._identity(source); self._locator(locator)
        observed_at = timestamp(observed_at).isoformat()
        if coverage not in ('partial', 'complete', 'failed') or (coverage == 'failed' and records):
            raise ValueError('invalid coverage status')
        if len({r['external_id'] for r in records}) != len(records):
            raise ValueError('duplicate source identity in batch')
        for r in records:
            self._identity(r['external_id'], r['title']); self._locator(r['source_url'])
            timestamp(r['deadline'])
            if not isinstance(r.get('requirements_complete'), bool):
                raise ValueError('explicit requirement completeness required')
            if not isinstance(r.get('requirements'), list) or not isinstance(r.get('fields'), list):
                raise ValueError('explicit requirement and field mapping lists required')
            ids = set()
            for req in r['requirements']:
                self._identity(req['id'], req['key'], req['evidence'])
                if req['id'] in ids or req['operator'] not in ('eq','gte','contains') or 'expected' not in req:
                    raise ValueError('invalid requirement')
                if req.get('stage') not in ('initial','onboarding') or type(req.get('mandatory')) is not bool:
                    raise ValueError('explicit stage and mandatory status required')
                ids.add(req['id'])
            for field in r['fields']:
                self._identity(field['id'], field['key'], field['evidence'])
                if field['id'] in ids or type(field.get('founder_only')) is not bool:
                    raise ValueError('invalid field mapping')
                ids.add(field['id'])
            canonical(r)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            prior = self.db.execute('SELECT last_run FROM procurement_sources WHERE source=?',(source,)).fetchone()
            if prior and prior[0] >= observed_at:
                raise ValueError('source observation is stale or duplicate')
            for r in records:
                revision = digest(r)
                self.db.execute('INSERT OR IGNORE INTO procurement_opportunities VALUES (?,?,?,?,?)',
                                (source,r['external_id'],revision,canonical(r),observed_at))
                self.db.execute('INSERT INTO procurement_heads VALUES (?,?,?,?) ON CONFLICT(source,external_id) DO UPDATE SET revision=excluded.revision, observed_at=excluded.observed_at',
                                (source,r['external_id'],revision,observed_at))
            self.db.execute('INSERT INTO procurement_sources VALUES (?,?,?,?) ON CONFLICT(source) DO UPDATE SET locator=excluded.locator,last_run=excluded.last_run,coverage=excluded.coverage',
                            (source,locator,observed_at,coverage))
            if coverage == 'complete':
                self.db.execute('''INSERT INTO procurement_complete_observations(source,observed_at) VALUES (?,?)
                    ON CONFLICT(source) DO UPDATE SET observed_at=excluded.observed_at''', (source,observed_at))
            self.db.commit()
        except Exception:
            self.db.rollback(); raise

    def claim(self, tenant: str, key: str, *, value: Any, evidence: str, verified: bool, expires: str | None = None):
        """Record an upstream assertion. Authorization and evidence review occur outside this module."""
        self._identity(tenant,key,evidence)
        if type(verified) is not bool:
            raise ValueError('explicit verification flag required')
        if expires is not None: timestamp(expires)
        payload = canonical(dict(value=value,evidence=evidence,verified=verified,expires=expires))
        self.db.execute('INSERT INTO procurement_claims VALUES (?,?,?) ON CONFLICT(tenant,claim_key) DO UPDATE SET payload=excluded.payload',(tenant,key,payload))

    def _claim(self, tenant, key, now):
        row = self.db.execute('SELECT payload FROM procurement_claims WHERE tenant=? AND claim_key=?',(tenant,key)).fetchone()
        if not row: return None
        c = json.loads(row[0])
        return c if c['verified'] and (c['expires'] is None or timestamp(c['expires']) > now) else None

    def _prepare(self, tenant, source, external_id, now, max_age):
        row = self.db.execute('''SELECT h.revision,o.payload,h.observed_at FROM procurement_heads h
        JOIN procurement_opportunities o USING(source,external_id,revision)
        WHERE h.source=? AND h.external_id=?''',(source,external_id)).fetchone()
        if row is None: raise KeyError((source,external_id))
        rev, r = row[0], json.loads(row[1]); assessments=[]; blockers=[]; fields={}
        def block(kind,key,evidence):
            blockers.append(dict(kind=kind,key=key,evidence=evidence))
        if not r['requirements_complete']: block('research','requirements_complete',r['source_url'])
        if timestamp(r['deadline']) <= now: block('closed','deadline',r['source_url'])
        observed = timestamp(row[2])
        source_row = self.db.execute('SELECT coverage,last_run FROM procurement_sources WHERE source=?',(source,)).fetchone()
        complete = self.db.execute('SELECT observed_at FROM procurement_complete_observations WHERE source=?',(source,)).fetchone()
        if source_row[0]=='failed': block('research','source_unavailable',r['source_url'])
        if observed > now or timestamp(source_row[1]) > now:
            block('research','observation_after_evaluation',r['source_url'])
        elif now-observed >= max_age:
            block('research','opportunity_observation_expired',r['source_url'])
        if complete and timestamp(complete[0]) > observed:
            block('research','not_observed_in_complete_scan',r['source_url'])
        for req in r['requirements']:
            c = self._claim(tenant,req['key'],now)
            verdict = 'unknown' if c is None else ('pass' if match(c['value'],req['operator'],req['expected']) else 'fail')
            assessments.append(dict(id=req['id'],key=req['key'],stage=req['stage'],mandatory=req['mandatory'],verdict=verdict,requirement_evidence=req['evidence'],claim_evidence=c['evidence'] if c else None))
            if req['mandatory'] and req['stage']=='initial' and verdict!='pass':
                block('ineligible' if verdict=='fail' else 'fact',req['key'],req['evidence'])
        for field in r['fields']:
            c = self._claim(tenant,field['key'],now)
            if field['founder_only']: block('founder_action',field['key'],field['evidence'])
            elif c is None: block('fact',field['key'],field['evidence'])
            else: fields[field['id']]=dict(value=c['value'],evidence=c['evidence'])
        kinds={b['kind'] for b in blockers}
        state='closed' if 'closed' in kinds else 'ineligible' if 'ineligible' in kinds else 'needs_review' if blockers else 'prepared'
        draft=dict(schema='arc.procurement-draft/v1',tenant=tenant,source=source,external_id=external_id,revision=rev,title=r['title'],deadline=r['deadline'],source_url=r['source_url'],observed_at=row[2],state=state,assessments=assessments,fields=fields,blockers=blockers)
        fp=digest(draft)
        self.db.execute('INSERT OR IGNORE INTO procurement_drafts VALUES (?,?,?,?,?,?)',(tenant,source,external_id,rev,fp,canonical(draft)))
        return dict(draft,fingerprint=fp)

    def run(self, tenant: str, *, as_of: str | None=None, max_observation_age_days: int=7):
        """Evaluate current records, not a historical snapshot. Freshness is caller-configurable."""
        self._identity(tenant)
        if type(max_observation_age_days) is not int or not 1 <= max_observation_age_days <= 365:
            raise ValueError('max_observation_age_days must be an integer in 1..365')
        max_age = timedelta(days=max_observation_age_days)
        now=timestamp(as_of) if as_of else datetime.now(timezone.utc)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            rows=self.db.execute('SELECT source,external_id FROM procurement_heads ORDER BY source,external_id').fetchall()
            drafts=[self._prepare(tenant,r[0],r[1],now,max_age) for r in rows]
            queue={}
            for draft in drafts:
                if draft['state'] in ('closed','ineligible') or any(b['kind']=='research' for b in draft['blockers']): continue
                for b in draft['blockers']:
                    if b['kind'] not in ('fact','founder_action'): continue
                    key=(b['kind'],b['key']); entry=queue.setdefault(key,dict(kind=key[0],key=key[1],opportunities=[]))
                    item=dict(source=draft['source'],external_id=draft['external_id'])
                    if item not in entry['opportunities']: entry['opportunities'].append(item)
            coverage=[dict(r) for r in self.db.execute('SELECT * FROM procurement_sources ORDER BY source')]
            self.db.commit()
        except Exception:
            self.db.rollback(); raise
        return dict(schema='arc.procurement-report/v1',tenant=tenant,coverage=coverage,applications=drafts,founder_queue=list(queue.values()),external_execution_enabled=False)
