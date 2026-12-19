"""Audit capacity messages on the original completed formal functional batches."""
import gzip
import json
from pathlib import Path
import argparse
from collections import Counter
import capacity
from prepare import SOURCES, HERE


def review(root):
    counts={}
    for study,source in SOURCES.items():
        total=Counter()
        for f in (root/source).glob('sessions/*/attempts/*/result.json'):
            info=json.loads(f.read_bytes())
            if (info['status']!='complete' or info['phase']!='study'
                or info.get('tool','runtimeguard')!='runtimeguard'):
                continue
            for side in ('first','second'):
                shot=json.loads(gzip.decompress((f.parent/(side+'.json.gz')).read_bytes()))
                row=capacity.diagnostics(shot)
                if row['policies']!=info['count']:
                    raise ValueError('incomplete snapshot')
                total.update(row)
        counts[study]=dict(total)
    if counts!={'D1':dict(policies=40,replay_labels=40,size_errors=40),
                'E4':dict(policies=160,replay_labels=54,size_errors=54)}:
        raise ValueError('unexpected historical inventory '+str(counts))
    return counts


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--experiments',type=Path,default=HERE.parent)
    print(json.dumps(review(p.parse_args().experiments),indent=2,sort_keys=True))
