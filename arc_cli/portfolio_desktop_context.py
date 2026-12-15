"""Pure fixture desktop context checks; no UI, network or authority creation."""
from __future__ import annotations
import json
from .portfolio_graph import digest, STAGES, graph, CATALOG as CATALOG_NAMES


def current_selection(request_client, active_client, requested_run, active_run, record):
    if request_client is None or request_client is not active_client:
        return None
    if not requested_run or requested_run != active_run:
        return None
    if not isinstance(record, dict) or record.get('id') != requested_run:
        return None
    return record


def approval_review(record):
    """Describe the full existing fixture plan, not a new action or approval."""
    if not isinstance(record, dict) or record.get('status') != 'awaiting_approval':
        raise ValueError('No current objective awaits approval.')
    run, plan, plan_hash = record.get('id'), record.get('plan'), record.get('plan_hash')
    if not isinstance(run, str) or not run or not isinstance(plan, dict):
        raise ValueError('Incomplete fixture plan; approval unavailable.')
    if plan.get('schema') != 'arc.portfolio-graph/v1' or plan.get('profile') != 'fixture-only':
        raise ValueError('Unexpected runtime profile; approval unavailable.')
    if digest([run, plan]) != plan_hash:
        raise ValueError('Plan integrity mismatch; approval unavailable.')
    if record.get('approval') is not None:
        raise ValueError('Plan already has an approval.')
    return {'run': run, 'plan_hash': plan_hash,
            'display': 'Fixture only — no live tools or external execution.\n'
                       'Objective ID: '+run+'\nPlan digest: '+plan_hash+'\n\n'
                       +json.dumps(plan, indent=2, ensure_ascii=False)
                       +'\n\nAuthorize this exact fixture plan?'}


def objective_projection(record):
    """Derive a read-only fixture inspector from the actual current plan.

    This is not an IML wire contract or a verification receipt. Completed
    checkpoints do not establish independently verified outcomes.
    """
    if not isinstance(record, dict):
        raise ValueError('Objective snapshot unavailable.')
    run, name, plan = record.get('id'), record.get('name'), record.get('plan')
    cursor, status = record.get('cursor'), record.get('status')
    if not isinstance(run, str) or not run or not isinstance(name, str):
        raise ValueError('Incomplete objective identity.')
    if (not isinstance(plan, dict) or digest([run, plan]) != record.get('plan_hash')
            or name not in CATALOG_NAMES or plan != graph(name)):
        raise ValueError('Unrecognized or modified fixture plan.')
    if type(cursor) is not int or not 0 <= cursor <= len(STAGES):
        raise ValueError('Invalid checkpoint cursor.')
    if status not in ('queued', 'awaiting_approval', 'verified', 'failed', 'cancelled'):
        raise ValueError('Unknown objective status.')
    if ((status == 'verified' and cursor != len(STAGES))
            or (status == 'awaiting_approval' and cursor != STAGES.index('execute'))
            or (status == 'queued' and cursor == len(STAGES))):
        raise ValueError('Inconsistent objective checkpoint.')
    rows = []
    for index, node in enumerate(plan['nodes']):
        if status == 'failed' and index == cursor - 1:
            state = 'failure boundary (inspect receipts)'
        elif index < cursor:
            state = 'checkpoint passed'
        elif index == cursor and status == 'awaiting_approval':
            state = 'awaiting approval'
        elif index == cursor and status == 'queued':
            state = 'next checkpoint'
        elif status in ('failed', 'cancelled'):
            state = 'not confirmed'
        else:
            state = 'pending'
        rows.append((node['id'], ', '.join(node['depends_on']) or '—', state))
    return {'objective': plan['objective'], 'status': status, 'rows': rows,
            'cursor': cursor, 'total': len(STAGES)}


def receipt_projection(run, events):
    """Check the fixture receipt chain before presenting the evidence."""
    if not isinstance(run, str) or not run or not isinstance(events, list):
        raise ValueError('Invalid receipt envelope.')
    previous = None
    rows = []
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get('node'), str) or 'payload' not in event:
            raise ValueError('Malformed receipt.')
        if (event.get('previous') != previous
                or event.get('hash') != digest([run, event['node'], event['payload'], previous])):
            raise ValueError('Receipt chain mismatch.')
        previous = event['hash']
        rows.append((event['node'], previous))
    return rows


def runtime_health(report):
    """Admit only the documented fixture profile and known role/state."""
    if (not isinstance(report, dict) or report.get('profile') != 'fixture-only'
            or report.get('role') not in ('client', 'operator')
            or report.get('worker') not in ('starting', 'running', 'stopped', 'failed')):
        raise ValueError('Unrecognized fixture runtime health response.')
    return report['role'], report['worker']


def checked_fixture_action(client, operation, *, name=None, run=None, plan_hash=None):
    """Recheck authority before dispatch. Never retry or infer an outcome."""
    if operation not in ('submit', 'approve', 'cancel', 'shutdown'):
        raise ValueError('Unsupported fixture operation.')
    role, worker = runtime_health(client.health())
    if worker != 'running':
        raise ValueError('Fixture worker is not running.')
    if operation != 'submit' and role != 'operator':
        raise ValueError('Operator authority required.')
    if operation == 'submit':
        if name not in CATALOG_NAMES:
            raise ValueError('Unknown fixture objective.')
        return client.submit(name)
    if operation == 'shutdown':
        return client.call('/v1/shutdown', {})
    record = client.show(run)
    if not isinstance(record, dict) or record.get('id') != run:
        raise ValueError('Objective identity changed.')
    objective_projection(record)
    if operation == 'approve':
        review = approval_review(record)
        if review['plan_hash'] != plan_hash:
            raise ValueError('Plan changed since review.')
        return client.approve(run, plan_hash)
    if record['status'] in ('verified', 'failed', 'cancelled'):
        raise ValueError('Objective is already terminal.')
    return client.cancel(run)
