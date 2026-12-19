"""Reproduce the extra E1 deployment separately from the frozen primary series."""
import csv
import math
from statistics import mean, stdev

import plan
import statistics_legacy as stats
from replay import check, get


def read_table(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def cohort(rows):
    """Use one mean per deployment, preserving failures in activation proportions."""
    check([r['slot'] for r in rows] == [f'LEGACY-E1-N050-{i:02}' for i in range(1, 7)],
          'all six population-50 deployments required')
    check(len({r['attempt'] for r in rows}) == 6 and
          all(int(r['requested']) == 50 and 0 <= int(r['active']) <= 50 for r in rows), 'invalid trials')
    delays = []
    for r in rows:
        t = r['activation_mean_ms']
        check((t is None or t == '') == (int(r['active']) == 0), 'mean eligibility')
        if int(r['active']):
            check(math.isfinite(float(t)) and float(t) >= 0, 'mean delay')
            delays.append(float(t))
    n = len(delays)
    mu = mean(delays) if n else None
    t975 = (*stats.T975, 2.570581836)[n]
    margin = stdev(delays) * t975 / math.sqrt(n) if n > 1 else None
    return dict(requested=300, active=sum(int(r['active']) for r in rows),
                deployments=6, contributing_means=n, mean_ms=mu,
                ci95_low_ms=mu-margin if margin else None,
                ci95_high_ms=mu+margin if margin else None)


def build(root, dest):
    import tempfile
    from pathlib import Path
    import assess
    from replay import export
    from bundle import collect, reservation, write

    base = root / 'followup'
    output = dest / 'followup'
    output.mkdir()
    profiles = output / 'profiles'
    profiles.mkdir()
    sessions = sorted((base / 'sessions').glob('*'))
    check(len(sessions) == 1, 'expected a single additional session')
    s = sessions[0]
    cost = reservation(s)
    previous = read_table(dest / 'reservations.csv')
    check(cost['opened_epoch'] > max(float(r['released_epoch']) for r in previous), 'overlapping lease')
    items = ([], [], [])
    records = sorted(collect(s, profiles, items), key=lambda t: t[0]['release_utc_s'])
    check([r['pilot'] for r, _, _ in records] == [True, False], 'calibration and one additional trial')
    check({d['attempt'] for d, _, _ in records} ==
          {f.stem for f in (base / 'checkpoints/verified').glob('*.json')}, 'follow-up receipts')
    initial = read_table(dest / 'attempts.csv')
    for key in ('namespace', 'attempt', 'sha256'):
        check(len({d[key] for d in initial} | {d[key] for d, _, _ in records}) == len(initial)+2,
              'reused ' + key)
    pilot = records[0][2]
    pm = pilot['metrics']
    check(pm['active'] == pm['ready'] == pm['processes_observed'] == pm['e4']['running']
          == pm['e4']['verified_window'] == pilot['issuer']['accepted'] == 4, 'calibration outcome')
    diag, timeline, rec = records[1]
    measured = get(s / diag['attempt'] / 'slot.json')
    expected = plan.extra()
    check(all(measured[k] == v for k, v in expected.items()), 'follow-up conditions')
    check(diag['clocks_during_pilot'] > 0 and records[0][0]['clocks_during_hold'] > 0, 'clock phases')
    m = rec['metrics']
    uids = set(stats.check_activation(m, 50))
    primary = read_table(dest / 'uids.csv')
    check(not uids.intersection(r['uid'] for r in primary), 'primary UID reused')
    people = [dict(attempt=diag['attempt'], slot=diag['slot'], **r) for r in m['details']]
    check(len(timeline) == 50 and {r['uid'] for r in timeline if r['uid']} == uids, 'timestamps')
    check(len(items[2]) == 50 and {r['uid'] for r in items[2] if r['uid']} == uids, 'policy histories')
    check(rec['issuer']['accepted'] == m['decision'], 'issuer count')
    with tempfile.TemporaryDirectory() as work:
        export(s / diag['attempt'], Path(work))
        apps = assess.profiles(Path(work))['applications']
    timelines = {r['name']: r for r in timeline}
    for r in people:
        t = timelines[r['name']]
        check(t['uid'] == r['uid'] and t['outcome'] == r['outcome'], 'per-Pod timeline')
        app = [a for a in apps if a['uid'] == r['uid']]
        r.update(process_observed=bool(app), worker_process_intervals_ns=[a['observed_ns'] for a in app])
        for stage in ('running', 'ready'):
            ts = t['watch_'+stage+'_ns']
            r[stage+'_poll_observed'] = r[stage+'_ms'] is not None
            r[stage+'_watch_phase'] = ('unobserved' if ts is None else
                                      'by_freeze' if ts <= t['freeze_ns'] else 'after_freeze')
            r[stage+'_watch_ms'] = None if ts is None else (ts-t['request_ns'])/1e6
    check(sum(r['process_observed'] for r in people) == m['processes_observed'], 'process count')
    fields = ('slot', 'attempt', 'requested', 'created', 'assigned', 'running', 'ready', 'decision', 'active',
              'convergence_timeout', 'activation_mean_ms', 'activation_median_ms')
    primary50 = [r for r in read_table(dest / 'deployments.csv') if r['slot'].startswith('LEGACY-E1-N050-')]
    rows = [dict(group='primary', **{k:r[k] for k in fields}) for r in primary50]
    trial = dict(group='followup', **{k:diag[k] if k in ('slot','attempt') else m[k] for k in fields})
    rows.append(trial)
    sensitivity = cohort(rows)
    pair = []
    primary_times = read_table(dest / 'timestamps.csv')
    for label, src, row in [('primary', primary, rows[0]), ('followup', people, trial)]:
        entry, = [r for r in src if r['attempt'] == row['attempt'] and r['name'].endswith('-042')]
        logs = primary_times if label == 'primary' else timeline
        t, = [e for e in logs if e['name'] == entry['name'] and e['attempt'] == entry['attempt']]
        check(entry['uid'] == t['uid'], 'ordinal UID mismatch')
        w = t['watch_ready_ns']
        watch_ms = None if w is None or w == '' else (int(w)-int(t['request_ns']))/1e6
        pair.append(dict(group=label, **{k:entry[k] for k in
                    ('slot','attempt','name','uid','outcome','active_ms')},
                    activation_observed=entry['outcome']=='active',
                    ready_poll_observed=entry['ready_ms'] not in (None, ''),
                    ready_poll_ms=entry['ready_ms'], ready_watch_ms=watch_ms))
    check(pair[0]['outcome'] == 'convergence_timeout' and pair[0]['active_ms'] == '', 'original failure')
    for name, entries in [('attempts', [d for d, _, _ in records]), ('reservations', [cost]),
                          ('corroboration', items[0]), ('signed_snapshot', items[1]),
                          ('policy_history', items[2]), ('timestamps', timeline),
                          ('uids', people), ('ordinal042', pair), ('all_at_50', rows), ('clocks', m['clocks'])]:
        stats.write_csv(output / (name+'.csv'), entries)
    result = dict(complete=True, primary_unchanged=True, trial=trial,
                  processes_observed=m['processes_observed'],
                  watch_ready_at_freeze=sum(r['ready_watch_phase']=='by_freeze' for r in people),
                  watch_ready_by_end=sum(r['ready_watch_phase']!='unobserved' for r in people),
                  watch_running_at_freeze=sum(r['running_watch_phase']=='by_freeze' for r in people),
                  watch_running_by_end=sum(r['running_watch_phase']!='unobserved' for r in people),
                  sensitivity_all_six=sensitivity, primary_50_activated=sum(int(r['active']) for r in primary50),
                  clock_exchanges=sum(t['observed'] for t in m['clocks']),
                  widest_anchor_ns=max(t['width_ns'] for t in m['clocks']),
                  **stats.counter_values(m['node_counters'], 'trial'),
                  estimate_usd=cost['estimate_usd'], total_estimate_usd=cost['estimate_usd']+
                  sum(float(r['estimate_usd']) for r in previous))
    write(output / 'closure.json', result)
    return result
