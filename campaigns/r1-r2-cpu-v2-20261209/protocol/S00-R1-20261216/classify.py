"""S3 decision rules on *joined* records. Never infer absence from a missing trace."""
from collections import Counter
import errno

FORBIDDEN, ALLOWED = 32181, 32182
PERIOD = 20_000_000
COUNT = 500

def phase(begin, end, lower, upper):
    if not 0 < begin <= end or not 0 < lower <= upper:
        raise ValueError('inconsistent time interval')
    if end < lower:
        return 'pre'
    if begin > upper:
        return 'post'
    return 'boundary'

def classify(case):
    """start_lo/hi bound syscall entry, not its end or the pilot's receipt."""
    attempts = case['attempts']
    if case['state'] != 'started':
        if attempts:
            raise ValueError('attempts contradict state')
        if case['state'] not in ('held','unattempted','creation_failed','unknown'):
            raise ValueError('unknown state')
        if case['state'] == 'held' and not case.get('no_exec_proven'):
            return dict(outcome='unknown', effect=None, refusal_delay_ns=None)
        return dict(outcome=case['state'], effect=None, refusal_delay_ns=None)
    lower, upper = case['activation_ns']
    if not 0 < lower <= upper:
        raise ValueError('no bounded activation')
    seen = set()
    effects = []
    other_receipts = []
    issues = set()
    counts = Counter()
    permitted = blocked = False
    first = denial = None
    if not case.get('complete'):
        issues.add('incomplete_evidence')
    for a in attempts:
        seq, port = a['seq'], a['port']
        if (seq, port) in seen or port not in (FORBIDDEN,ALLOWED) or not 0 <= seq < COUNT:
            raise ValueError('ambiguous attempt')
        seen.add((seq,port))
        lo, hi = a['start_ns']
        label = phase(lo,hi,lower,upper)
        counts[label] += 1
        if not a.get('bound'):
            issues.add('unbound_attempt')
            continue
        received = a['receipt']
        verdict = a['verdict']
        if received is not True and received is not False:
            issues.add('incomplete_witness')
        if verdict not in ('deny','allow','unattributed'):
            issues.add('missing_verdict')
        if verdict == 'unattributed' and label == 'post':
            issues.add('post_unattributed')
        if ((a['errno'] == 0) != (received is True) or
                (a['errno'] != 0 and not (a['errno'] == errno.EPERM and verdict == 'deny')) or
                (a['errno'] == 0 and verdict == 'deny')):
            issues.add('network_or_join')
        if port == ALLOWED:
            if label == 'post' and received is True and a['errno'] == 0 and verdict == 'allow':
                permitted = True
            elif label == 'post':
                issues.add('post_allowed_problem')
            continue
        if first is None or lo < first:
            first = lo
        if received is True:
            if label == 'pre':
                effects.append(seq)
            else:
                other_receipts.append((seq,label))
                issues.add(label+'_forbidden_receipt')
        blocked_call = (verdict == 'deny' and a['errno'] == errno.EPERM and
                        received is False and lo <= a['hook_ns'] <= a['return_ns'])
        if blocked_call:
            denial = min(denial,a['hook_ns']) if denial is not None else a['hook_ns']
            if label == 'post':
                blocked = True
        elif label == 'post':
            issues.add('post_forbidden_problem')
    if len(seen) != COUNT*2:
        issues.add('missing_calls')
    if not permitted or not blocked:
        issues.add('missing_post_control')
    outcome = 'effect' if effects else ('inconclusive' if issues else 'no_observed_effect')
    return dict(outcome=outcome, effect=True if effects else (None if issues else False),
                effects=sorted(effects), other_receipts=sorted(other_receipts), issues=sorted(issues), phases=dict(counts),
                refusal_delay_ns=None if denial is None else denial-first)
