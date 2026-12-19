"""Summarize one E1 attempt from normalized pilot observations. No VM access."""
import argparse
import json
from pathlib import Path
from statistics import mean, median
from plan import validation_rows

STAGES = ('assigned', 'running', 'ready', 'decision', 'active')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def stamp(x):
    return type(x) is int and x >= 0


def summarize(run):
    slot = next((r for r in validation_rows() if r['slot'] == run['slot'] and r['series'] == 'E1'), None)
    check(slot and run['attempt'] and run['pilot_boot_id'] and run['clock'] == 'CLOCK_MONOTONIC', 'origin')
    check(run['previous_absent'] is True and run['stream_complete'] is True, 'uncertain history')
    check(stamp(run['system_pods']) and stamp(run['other_pods']) and
          run['system_pods'] + run['other_pods'] <= 110, 'occupancy')
    for key in ('cpu_online', 'user_cpus', 'user_mask', 'max_pods', 'concurrency', 'mode', 'command', 'converge_timeout_s'):
        check(type(run[key]) is type(slot[key]) and run[key] == slot[key], key)
    end = run['freeze_ns']
    check(stamp(end) and len(run['rows']) == slot['pods'], 'roster')
    names, uids, details = set(), set(), []
    for r in run['rows']:
        check(r['attempt'] == run['attempt'] and r['pilot_boot_id'] == run['pilot_boot_id'], 'mixed history')
        name, uid, start = r['name'], r['uid'], r['request_ns']
        check(isinstance(name, str) and name and name not in names and stamp(start) and start <= end, 'request')
        names.add(name)
        outcome = r['outcome']
        check(outcome in ('create_failed', 'assignment_timeout', 'decision_failed',
                          'convergence_timeout', 'active'), 'unknown outcome')
        if outcome == 'create_failed':
            check(uid is None, 'inconsistent failed creation')
        else:
            check(isinstance(uid, str) and uid and uid not in uids, 'missing or repeated UID')
            uids.add(uid)
        times = {key: r[key + '_ns'] for key in STAGES}
        for t in times.values():
            check(t is None or (stamp(t) and start <= t <= end and uid is not None), 'observation bounds')
        check((times['active'] is not None) == (outcome == 'active'), 'activation outcome')
        check((times['decision'] is not None) == (outcome in ('convergence_timeout', 'active')), 'decision outcome')
        if outcome == 'active':
            check(r['policy_uid_target'] == uid and r['policy_decision'] == 'active'
                  and bool(r['enforcement_ready_at']) and times['decision'] <= times['active'], 'activation predicate')
        stopped = r['assignment_timeout_ns']
        if outcome == 'assignment_timeout':
            check(stamp(stopped) and start <= stopped <= end, 'assignment timeout')
        else:
            check(stopped is None, 'unexpected assignment timeout')
        late = stopped is not None and times['assigned'] is not None and times['assigned'] > stopped
        details.append(dict(name=name, uid=uid, outcome=outcome, assignment_seen_after_timeout=late,
                            **{k + '_ms': (v - start) / 1e6 if v is not None else None for k, v in times.items()}))
    delays = [d['active_ms'] for d in details if d['active_ms'] is not None]
    return dict(slot=slot['slot'], attempt=run['attempt'], requested=slot['pods'], created=len(uids),
                available_before=110-run['system_pods']-run['other_pods'],
                **{k: sum(d[k + '_ms'] is not None for d in details) for k in STAGES},
                **{k: sum(d['outcome'] == k for d in details) for k in
                   ('create_failed', 'assignment_timeout', 'decision_failed', 'convergence_timeout')},
                assignment_seen_after_timeout=sum(d['assignment_seen_after_timeout'] for d in details),
                activation_mean_ms=mean(delays) if delays else None,
                activation_median_ms=median(delays) if delays else None, details=details)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('journal', type=Path)
    print(json.dumps(summarize(json.loads(parser.parse_args().journal.read_bytes())), indent=2, allow_nan=False))
