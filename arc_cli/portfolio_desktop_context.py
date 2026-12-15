"""Pure fixture desktop context checks; no UI, network or authority creation."""
from __future__ import annotations
import json
from .portfolio_graph import digest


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
