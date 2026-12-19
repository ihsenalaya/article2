"""Offline pilot replay for the positive observations only. No cluster access."""
from pathlib import Path
import argparse
import json
import subprocess
import sys
import capacity
from prepare import SOURCES, HERE


def review(study, folder):
    sys.path.insert(0, str(folder))
    if study == 'D1':
        from assessment import read_pair
    else:
        from verify import replay as read_pair
    results=[]
    for path in sorted(folder.glob('sessions/*/attempts/*/result.json')):
        r=json.loads(path.read_bytes())
        if r['phase']!='pilot' or r.get('tool','runtimeguard')!='runtimeguard':
            continue
        if study=='E4' and r['kind'] not in ('move','restart'):
            continue
        if r['status']!='complete' and not (path.parent/'measurement-review.json').exists():
            continue
        pairs, states=read_pair(path.parent)
        if len(pairs)!=1 or len(states)!=2:
            raise ValueError('pilot unit count')
        pair=pairs[0]
        if study=='D1':
            try:
                capacity.verify_pilot(pair)
                passed=all(row['signature'] for row in states)
            except ValueError:
                passed=False
        else:
            passed=all(pair[k] for k in ('lifecycle','signed_pair','linked_pair'))
        results.append(dict(study=study,attempt=r['id'],condition=r['kind'],
                            signatures=sum(v['signature'] for v in states),
                            linkage=pair['linked_pair'],would_proceed=passed))
    print(json.dumps(results))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiments',type=Path,default=HERE.parent)
    parser.add_argument('--study',choices=tuple(SOURCES))
    args=parser.parse_args()
    if args.study:
        review(args.study, args.experiments/SOURCES[args.study])
        return
    results=[]
    for study in SOURCES:
        proc=subprocess.check_output([sys.executable,'-B',__file__,'--study',study,
                                      '--experiments',str(args.experiments.resolve())])
        results.extend(json.loads(proc))
    observed={(row['study'],row['condition']):row['would_proceed'] for row in results}
    expected={('D1','move'):False,('E4','restart'):True,('E4','move'):False}
    if observed!=expected or len(results)!=3:
        raise ValueError('pilot regression')
    print(json.dumps(results,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
