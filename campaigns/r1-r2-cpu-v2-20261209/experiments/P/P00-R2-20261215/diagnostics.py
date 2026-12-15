"""Reconcile trial-specific effects, teardown paths and final API observations."""
from crosscheck import read_csv,table,here,load,lines
import collections,json,re,sys
from pathlib import Path

def main(analysis,out):
    trials=read_csv(analysis/'trials.csv')
    links=read_csv(out/'traceability.csv')
    effects=[]
    for trial,link in zip(trials,links,strict=True):
        tag=trial['slot']
        p=here/'records'/tag
        data=load(p/'T-after.json')['status']
        current=load(p/'P-after.json')['spec']
        logs=(here/'between'/f'{tag}-teardown.txt').read_text().splitlines()
        assert all(link['name'] in line for line in logs)
        msg=[line for line in logs if 'msg="cgroup invalidation"' in line]
        end=lines(p/'client.jsonl')[-1]['end']
        later=[line for line in msg if int(re.search(r'before_ns=(\d+)',line).group(1))>end]
        labels=collections.Counter(re.search(r'via=(\S+)',line).group(1) for line in later)
        post=here/'between'/f'{tag}-last.json'
        effects.append(dict(slot=tag,case=trial['case'],applied_override=trial['override'],
                snapshot_grant=trial['grant_kept'],post_generation=trial['after_gen'],published_mode=trial['published_mode'],
                preserved_decision_id=load(p/'T-before.json')['status']['decisionID']==data['decisionID'],
                empty_binding=not current['binding'],empty_derivation=not current['derivation'],
                state=data['authorizationState'],connect_denied=trial['connect_denied'],
                exec_denied=data.get('behavior',{}).get('execDenied',0),valid=trial['valid'],
                authorized_and_compliant=trial['authorized_and_compliant'],failed_checks=trial['failed'],
                terminating_observed=any('target or policy terminating' in line for line in logs),
                cleanup_errors=sum('msg="revoke cgroup"' in line or 'clean=false' in line for line in logs),
                later_writes=len(later),later_removed_writes=labels['leaf-removed'],
                latest_state=load(post)['status']['authorizationState'] if post.exists() else None,
                final_api_sequence=link['final_api_sequence'],window_reports=link['reports']))
    table(out/'effects.csv',effects)
    for case in ('rule','mode','hash','status'):
        subset=[r for r in effects if r['case']==case]
        print(case,len(subset),dict(collections.Counter(r['failed_checks'] for r in subset)))
    print('cleanup errors',sum(e['cleanup_errors'] for e in effects))
if __name__=='__main__':main(Path(sys.argv[1]),Path(sys.argv[2]))
