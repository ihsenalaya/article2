"""Write only the R2.12 historical audit roster. This module has no cluster client."""
import csv
import sys

TIMEOUT_S = {1: 60, 10: 90, 50: 180, 100: 300}


def plan():
    for series, levels in [('E1', TIMEOUT_S), ('E4', [100])]:
        for pods in levels:
            for rep in range(1, 6):
                yield dict(slot=f'LEGACY-{series}-N{pods:03d}-{rep:02d}',
                           series=series, repetition=rep, pods=pods,
                           concurrency=pods, converge_timeout_s=TIMEOUT_S[pods],
                           post_wait_s=40 if series == 'E4' else 0,
                           cpu_online=8, user_cpus=2, user_mask="0-1", max_pods=110, mode='audit',
                           command='sleep 3600', status='planned')


def extra():
    """Single requested follow-up. Never returned by the primary plan."""
    row = next(r for r in plan() if r['slot'] == 'LEGACY-E1-N050-01')
    return dict(row, slot='LEGACY-E1-N050-06', repetition=6)


def validation_rows():
    yield from plan()
    yield extra()


if __name__ == '__main__':
    rows = list(plan())
    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]), lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
