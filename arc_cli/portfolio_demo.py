"""Isolated, synthetic demonstration. Never invokes ARC runtime or live providers."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import tempfile


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class Demo:
    def __init__(self, directory):
        self.root = Path(directory)
        self.records = {'A': 'pending', 'B': 'pending'}
        self.approvals = {}
        self.events = []
        self.results = {}

    def event(self, state, **fields):
        event = {'scope': 'synthetic-demo', 'state': state, **fields}
        event['previous_digest'] = self.events[-1]['digest'] if self.events else None
        event['digest'] = digest(event)
        self.events.append(event)
        with (self.root / 'receipts.jsonl').open('a', encoding='utf-8') as f:
            f.write(json.dumps(event, sort_keys=True) + '\n')
        return event

    def approve(self, request, approver):
        if approver != 'demo-reviewer' or approver == request['actor']:
            return self.event('blocked', reason='separate designated reviewer required')
        key = digest(request)
        token = digest({'request': key, 'reviewer': approver, 'sequence': len(self.events)})
        self.approvals[token] = {'request': key, 'consumed': False}
        return self.event('approved', request_digest=key, approval=token)

    def execute(self, request, approval=None, *, simulate_fault=False):
        key = digest(request)
        if set(request) != {'actor', 'target', 'operation', 'idempotency'} or request['actor'] != 'demo-worker' or request['target'] not in self.records or request['operation'] != 'classify':
            return self.event('blocked', reason='scope or schema violation', request_digest=key)
        if request['idempotency'] in self.results:
            previous = self.results[request['idempotency']]
            if previous['request_digest'] != key:
                return self.event('blocked', reason='idempotency key conflict', request_digest=key)
            return self.event('replayed', original_digest=previous['digest'], request_digest=key)
        record = self.approvals.get(approval)
        if not record or record['request'] != key or record['consumed']:
            return self.event('blocked', reason='exact unused approval required', request_digest=key)
        record['consumed'] = True
        # The only provider is this fixed in-memory synthetic assignment.
        self.records[request['target']] = 'incorrect' if simulate_fault else 'classified'
        # Independent observation of the resulting synthetic state, not provider success alone.
        observed = self.records[request['target']]
        result = self.event('verified' if observed == 'classified' else 'claimed_not_verified',
                            request_digest=key, provider_claim='success', observed=observed,
                            expected='classified')
        self.results[request['idempotency']] = result
        return result


def run(scenario='all'):
    with tempfile.TemporaryDirectory(prefix='arc-portfolio-demo-') as tmp:
        demo = Demo(tmp)
        checks = {}
        r = {'actor': 'demo-worker', 'target': 'A', 'operation': 'classify', 'idempotency': 'one'}
        demo.event('observed', records=dict(demo.records))
        checks['unapproved_blocked'] = demo.execute(r)['state'] == 'blocked'
        checks['self_approval_blocked'] = demo.approve(r, 'demo-worker')['state'] == 'blocked'
        approval = demo.approve(r, 'demo-reviewer')['approval']
        wrong = {**r, 'target': 'B'}
        checks['changed_target_blocked'] = demo.execute(wrong, approval)['state'] == 'blocked'
        checks['verified_outcome'] = demo.execute(r, approval)['state'] == 'verified'
        checks['idempotent_replay'] = demo.execute(r, approval)['state'] == 'replayed'
        checks['idempotency_conflict'] = demo.execute(wrong, approval)['state'] == 'blocked'
        if scenario == 'all':
            second = {**r, 'target': 'B', 'idempotency': 'two'}
            checks['approval_not_transferable'] = demo.execute(second, approval)['state'] == 'blocked'
            approval2 = demo.approve(second, 'demo-reviewer')['approval']
            checks['false_success_not_verified'] = demo.execute(second, approval2, simulate_fault=True)['state'] == 'claimed_not_verified'
        stored = [json.loads(line) for line in (Path(tmp) / 'receipts.jsonl').read_text().splitlines()]
        previous = None
        valid = True
        for row in stored:
            current = row['digest']
            valid &= row['previous_digest'] == previous and digest({k:v for k,v in row.items() if k != 'digest'}) == current
            previous = current
        checks['receipt_chain_valid'] = bool(valid) and stored == demo.events
        return {'schema':'arc.portfolio-demo/v1', 'scope':'synthetic only; not production dispatcher', 'checks':checks, 'passed':all(checks.values()), 'events':stored}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', choices=['all','approval'], default='all')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    result = run(args.scenario)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print('ARC portfolio demonstration — SYNTHETIC ONLY')
        for key, value in result['checks'].items():
            print(f"{'PASS' if value else 'FAIL'}  {key}")
        print(f"{sum(result['checks'].values())}/{len(result['checks'])} checks passed")
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
