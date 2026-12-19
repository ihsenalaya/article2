"""Read-only admission for positive D1 and E4-ID follow-ups.

Only aggregated counts leave the pilot-side API response. Never modify ledger
entries, select observations or replace a stored adverse finding here.
"""
import base64
import json
import time

NAME = 'runtime-guard-decision-ledger'
NAMESPACE = 'aiops-system'
LIMIT = 1 << 20
# Sizing allowances for this fixed set of short, synthetic IDs. Recheck
# actual storage before every batch. This is not a Kubernetes reservation.
PER_DECISION = 1024
MARGIN = 64 * 1024


def evaluate(obj, planned):
    if type(planned) is not int or planned <= 0:
        raise ValueError('invalid reservation size')
    metadata = obj['metadata']
    if (obj['kind'] != 'ConfigMap' or obj['apiVersion'] != 'v1'
            or metadata['namespace'] != NAMESPACE or metadata['name'] != NAME
            or not metadata.get('uid') or not metadata.get('resourceVersion')
            or metadata.get('deletionTimestamp') or obj.get('immutable')):
        raise ValueError('unexpected or unavailable decision ledger')
    values = obj.get('data', {})
    binary = obj.get('binaryData', {})
    if not isinstance(values, dict) or not isinstance(binary, dict) or values.keys() & binary.keys():
        raise ValueError('unexpected ledger format')
    if not values:
        raise ValueError('missing decision history on the existing bench')
    used = sum(len(v.encode('utf-8')) for v in values.values())
    used += sum(len(base64.b64decode(v, validate=True)) for v in binary.values())
    required = planned * PER_DECISION + MARGIN
    return dict(records=len(values) + len(binary), used_bytes=used, free_bytes=LIMIT-used,
                planned_records=planned, allowed_bytes_each=PER_DECISION,
                margin_bytes=MARGIN, required_free_bytes=required,
                admitted=LIMIT-used >= required)


def check_capacity(kub, save, path, planned):
    raw = kub('get configmap '+NAME+' -n '+NAMESPACE+' -o json')
    row = evaluate(json.loads(raw), planned)
    save(path, dict(utc=time.time(), **row))
    if not row['admitted']:
        raise ValueError('insufficient decision ledger capacity')
    return row


def verify_pilot(counts):
    if any(counts.get(k) != 1 for k in ('identity', 'allowed_pair', 'policy_pair', 'linked_pair')):
        raise ValueError('pilot requires both verified active policies and complete linkage')

def diagnostics(shot):
    """Count API size errors by policy, keeping the raw reason and the message separate."""
    size_errors = replay_labels = 0
    for policy in shot['policies'].values():
        verified = [x for x in policy['status'].get('conditions', [])
                    if x.get('type') == 'Verified' and x.get('status') == 'False']
        replay_labels += any(x.get('reason') == 'ReplayDetected' for x in verified)
        size_errors += any(('ConfigMap "'+NAME+'"') in x.get('message', '')
                           and 'Too long: must have at most 1048576 bytes' in x.get('message', '')
                           for x in verified)
    return dict(policies=len(shot['policies']), replay_labels=replay_labels, size_errors=size_errors)
