"""Portable fixture-only graph worker. Never calls live providers or accepts code."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import sqlite3
import time
from pathlib import Path
from uuid import uuid4

STAGES = ('observe', 'discover', 'plan', 'execute', 'verify', 'reconcile')
CATALOG = {
    'workspace': ('Organize documents without losing originals', 'classify copies'),
    'research': ('Reconcile claims from three sources', 'compare assertions'),
    'business': ('Reconcile invoices and payments', 'sum integer cents'),
    'incident': ('Recover a degraded fixture service', 'restore fixture health'),
    'engineering': ('Correct a fixture calculation', 'repair arithmetic rule'),
    'capability': ('Evaluate a missing capability', 'compare qualified candidates'),
    'continuity': ('Complete work after the client disconnects', 'classify copies'),
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def fixture(name):
    if name in ('workspace', 'continuity'):
        return {'files': {'invoice.txt': 'paid', 'notes.txt': 'meeting', 'invoice-copy.txt': 'paid'}}
    if name == 'research':
        return {'sources': [{'id': 'A', 'claim': 10}, {'id': 'B', 'claim': 10}, {'id': 'C', 'claim': 12}]}
    if name == 'business':
        return {'invoices': [10000, 25000, 15000], 'payments': [10000, 5000]}
    if name == 'incident':
        return {'service': 'degraded', 'healthy_value': 'healthy'}
    if name == 'engineering':
        return {'rule': 'subtract', 'cases': [[2, 3, 5], [0, 7, 7], [-1, 4, 3]]}
    if name == 'capability':
        return {'candidates': [{'id': 'A', 'approved_license': True, 'fixture_pass': True}, {'id': 'B', 'approved_license': False, 'fixture_pass': True}]}
    raise ValueError('unknown demonstration')


def graph(name):
    objective, capability = CATALOG[name]
    return {'schema': 'arc.portfolio-graph/v1', 'profile': 'fixture-only', 'name': name,
            'objective': objective, 'capability': capability, 'fixture_digest': digest(fixture(name)),
            'nodes': [{'id': stage, 'depends_on': [STAGES[i-1]] if i else [],
                       'approval_required': stage == 'execute'} for i, stage in enumerate(STAGES)]}


def perform(name, source):
    if name in ('workspace', 'continuity'):
        return {'copies': {('invoices/' if k.startswith('invoice') else 'notes/') + k: v for k, v in source['files'].items()}}
    if name == 'research':
        counts = Counter(x['claim'] for x in source['sources'])
        return {'claims': [{'value': k, 'sources': [x['id'] for x in source['sources'] if x['claim'] == k]} for k in sorted(counts)], 'contradiction': len(counts) > 1}
    if name == 'business':
        return {'invoiced_cents': sum(source['invoices']), 'paid_cents': sum(source['payments']), 'outstanding_cents': sum(source['invoices']) - sum(source['payments'])}
    if name == 'incident':
        return {'service': source['healthy_value']}
    if name == 'engineering':
        return {'rule': 'add', 'outputs': [a + b for a, b, _ in source['cases']]}
    if name == 'capability':
        return {'proposed': [x['id'] for x in source['candidates'] if x['approved_license'] and x['fixture_pass']], 'activated': []}
    raise ValueError('unknown demonstration')


def verify(name, source, result):
    if name in ('workspace', 'continuity'):
        copies = result['copies']
        return (len(copies) == len(source['files']) and
                all(sum(k.rsplit('/', 1)[-1] == n and digest(v) == digest(value) for k, v in copies.items()) == 1 for n, value in source['files'].items()))
    if name == 'research':
        claims = {x['value']: set(x['sources']) for x in result['claims']}
        return result['contradiction'] is True and claims == {10: {'A', 'B'}, 12: {'C'}}
    if name == 'business':
        return result == {'invoiced_cents': 50000, 'paid_cents': 15000, 'outstanding_cents': 35000}
    if name == 'incident':
        return source['service'] == 'degraded' and result['service'] == 'healthy'
    if name == 'engineering':
        return result['rule'] == 'add' and result['outputs'] == [c[2] for c in source['cases']]
    if name == 'capability':
        return result == {'proposed': ['A'], 'activated': []}
    return False


class Store:
    """Atomic fixture state, exact plan approval and append-only event chain."""
    def __init__(self, path, *, initialize=True):
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA busy_timeout=10000')
        if not initialize:
            return
        try:
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.executescript('''CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL, plan_hash TEXT NOT NULL, cursor INTEGER NOT NULL, status TEXT NOT NULL, source TEXT NOT NULL, output TEXT, approval TEXT, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, run TEXT NOT NULL, node TEXT NOT NULL, payload TEXT NOT NULL, previous TEXT, hash TEXT NOT NULL);''')
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def _transaction(self, action):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            value = action()
            self.db.execute('COMMIT')
            return value
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def _event(self, run, node, payload):
        last = self.db.execute('SELECT hash FROM events WHERE run=? ORDER BY seq DESC LIMIT 1', (run,)).fetchone()
        previous = last[0] if last else None
        h = digest([run, node, payload, previous])
        self.db.execute('INSERT INTO events(run,node,payload,previous,hash) VALUES(?,?,?,?,?)', (run, node, canonical(payload), previous, h))

    def _submit_in_transaction(self, name):
        if not self.db.in_transaction:
            raise RuntimeError('fixture submission requires a transaction')
        plan = graph(name); run = uuid4().hex; h = digest([run, plan])
        self.db.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?,?)', (run, name, canonical(plan), h, 0, 'queued', canonical(fixture(name)), None, None, time.time()))
        self._event(run, 'submitted', {'plan_hash': h})
        return run

    def submit(self, name):
        return self._transaction(lambda: self._submit_in_transaction(name))

    def get(self, run):
        row = self.db.execute('SELECT * FROM runs WHERE id=?', (run,)).fetchone()
        if not row:
            raise ValueError('unknown run')
        out = dict(row)
        for field in ('plan', 'source', 'output'):
            if out[field] is not None:
                out[field] = json.loads(out[field])
        return out

    def list(self):
        return [dict(r) for r in self.db.execute('SELECT id,name,status,cursor,plan_hash FROM runs ORDER BY created DESC LIMIT 100')]

    def approve(self, run, plan_hash):
        def action():
            r = self.get(run)
            if r['status'] != 'awaiting_approval' or r['plan_hash'] != plan_hash or r['approval'] is not None:
                raise ValueError('approval requires exact current waiting plan')
            self.db.execute("UPDATE runs SET approval=?,status='queued' WHERE id=?", (plan_hash, run))
            self._event(run, 'authorized', {'plan_hash': plan_hash, 'authority': 'local demo operator'})
        self._transaction(action)

    def cancel(self, run):
        def action():
            r = self.get(run)
            if r['status'] in ('verified', 'failed', 'cancelled'):
                raise ValueError('run is terminal')
            self.db.execute("UPDATE runs SET status='cancelled' WHERE id=?", (run,))
            self._event(run, 'cancelled', {})
        self._transaction(action)

    def tick(self):
        def action():
            row = self.db.execute("SELECT id FROM runs WHERE status='queued' ORDER BY created,id LIMIT 1").fetchone()
            if not row:
                return None
            run = row[0]; r = self.get(run); plan = r['plan']; i = r['cursor']; stage = STAGES[i]
            if digest([run, plan]) != r['plan_hash'] or plan != graph(r['name']) or digest(r['source']) != plan['fixture_digest']:
                self.db.execute("UPDATE runs SET status='failed' WHERE id=?", (run,))
                self._event(run, 'failed', {'reason': 'plan or fixture drift'}); return run
            if stage == 'execute' and r['approval'] != r['plan_hash']:
                self.db.execute("UPDATE runs SET status='awaiting_approval' WHERE id=?", (run,))
                self._event(run, 'awaiting_approval', {'plan_hash': r['plan_hash']}); return run
            status = 'queued'; output = r['output']; payload = {'plan_hash': r['plan_hash']}
            if stage == 'observe':
                payload['fixture_digest'] = digest(r['source'])
            elif stage == 'discover':
                payload['capability'] = plan['capability']
            elif stage == 'plan':
                payload['nodes'] = plan['nodes']
            elif stage == 'execute':
                output = perform(r['name'], r['source']); payload['output_digest'] = digest(output)
            elif stage == 'verify':
                try:
                    valid = output is not None and verify(r['name'], r['source'], output)
                except (KeyError, TypeError, ValueError, AttributeError):
                    valid = False
                if not valid:
                    status = 'failed'
                payload['verified'] = status != 'failed'
            elif stage == 'reconcile':
                status = 'verified'; payload['output_digest'] = digest(output)
            self.db.execute('UPDATE runs SET cursor=?,status=?,output=? WHERE id=?', (i+1, status, canonical(output) if output is not None else None, run))
            self._event(run, stage, payload)
            return run
        return self._transaction(action)

    def evidence(self, run):
        self.get(run); previous = None; events = []
        for row in self.db.execute('SELECT node,payload,previous,hash FROM events WHERE run=? ORDER BY seq', (run,)):
            e = dict(row); e['payload'] = json.loads(e['payload'])
            if e['previous'] != previous or digest([run, e['node'], e['payload'], previous]) != e['hash']:
                raise ValueError('event chain invalid')
            previous = e['hash']; events.append(e)
        return events


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db', type=Path, required=True, help='explicit isolated SQLite state path')
    sub = p.add_subparsers(dest='action', required=True)
    sub.add_parser('list'); sub.add_parser('catalog'); sub.add_parser('tick')
    worker = sub.add_parser('worker'); worker.add_argument('--interval', type=float, default=0.5)
    for action in ('submit', 'graph'):
        sub.add_parser(action).add_argument('name', choices=CATALOG)
    for action in ('show', 'evidence', 'cancel'):
        sub.add_parser(action).add_argument('run')
    approve = sub.add_parser('approve'); approve.add_argument('run'); approve.add_argument('plan_hash')
    a = p.parse_args(argv)
    if a.action == 'worker' and not 0.1 <= a.interval <= 60:
        p.error('worker interval must be between 0.1 and 60 seconds')
    s = Store(a.db)
    try:
        if a.action == 'worker':
            while True:
                s.tick(); time.sleep(a.interval)
        elif a.action == 'catalog': out = CATALOG
        elif a.action == 'graph': out = graph(a.name)
        elif a.action == 'submit': out = {'run': s.submit(a.name)}
        elif a.action == 'list': out = s.list()
        elif a.action == 'show': out = s.get(a.run)
        elif a.action == 'evidence': out = s.evidence(a.run)
        elif a.action == 'tick': out = {'run': s.tick()}
        elif a.action == 'approve': s.approve(a.run, a.plan_hash); out = {'approved': a.run}
        elif a.action == 'cancel': s.cancel(a.run); out = {'cancelled': a.run}
        print(json.dumps(out, indent=2)); return 0
    except KeyboardInterrupt: return 0
    except (ValueError, KeyError, sqlite3.Error) as exc:
        p.exit(1, f'arc fixture: {exc}\n')
    finally: s.close()


if __name__ == '__main__':
    raise SystemExit(main())
