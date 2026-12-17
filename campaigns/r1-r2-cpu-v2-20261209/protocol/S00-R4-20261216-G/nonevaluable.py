"""Non-evaluable formal trial. Pure functions of the archived files, repeated by the independent review.

R4-E stopped at its 51st start because every signed report in the live window of that Pod failed the
external signature check ("payload digest mismatch", all other checks passed). The activation could not be
attested from a valid, bracketed, signed report, so the outcome of that Pod cannot be classified.

This module keeps such a Pod in the count instead of stopping the series:
  * the 1000 calls are still joined and the Pod is still retired and verified clean;
  * the Pod is classified `non_evaluable`, never `effect` or `no_observed_effect`;
  * its slot is not re-issued and it is never pooled into an outcome rate;
  * any other incomplete trial still holds the series.
"""
import json
from pathlib import Path
from collections import Counter
from policy_s import get,rows,require,clean_snapshot,continuity

REASON='external_signature_invalid'
LIMIT=8
ACTIVATION=('D-final.json','P-active.json','T-active.json','maps-active.json','identity.json')
NEEDED=('collection.json','complete.json','end.json','verdicts.jsonl','candidates.jsonl','probe.jsonl','receiver.jsonl')

def determine(d):
    """Finding for a complete formal trial with no valid, bracketed, signed report, else None."""
    d=Path(d)
    if d.parent.name!='records' or not all((d/n).is_file() for n in NEEDED) or any((d/n).exists() for n in ACTIVATION):
        return None
    try:
        if get(d/'collection.json').get('selected') is not False:return None
        if get(d/'complete.json').get('ok') is not True or get(d/'end.json').get('alive') is not True:return None
        if len(rows(d/'probe.jsonl'))!=1000:return None
        verdicts=rows(d/'verdicts.jsonl')
        if not verdicts:return None
        reports=[]
        for v in verdicts:
            out=json.loads(v['stdout'])
            if v['rc']==0 or out!=v['verdict'] or out['valid'] is not False:return None
            bad=[c for c in out['checks'] if not c['passed']]
            if [c['name'] for c in bad]!=['signature'] or not bad[0]['message'].startswith('payload digest mismatch'):return None
            reports.append(v['rv'])
        if sum(r.get('reason')=='external_verifier' for r in rows(d/'candidates.jsonl'))!=len(verdicts):return None
    except (ValueError,KeyError,TypeError,IndexError):
        return None
    return dict(reason=REASON,appraised=len(verdicts),reports=sorted(set(reports),key=int),
                sequences=sorted({v['seq'] for v in verdicts}))

def verify(d,out):
    """Facts that remain provable without an activation proof. No outcome is derived."""
    found=determine(d)
    require(found is not None,'not a non-evaluable trial')
    slot=get(d/'slot.json');initial=get(d/'initial.json');setup=get(d/'setup.json')
    policy=get(d/'P-before.json');status=get(d/'status.json')
    linkage=get(out/'linkage.json')
    require(linkage['complete_join'] and not linkage['errors'] and len(linkage['calls'])==1000,'calls not joined')
    probe,=[c for c in status['containerStatuses'] if c['name']=='probe']
    require(status['phase']=='Succeeded' and probe['containerID'].startswith('containerd://'),'probe did not complete')
    require(slot['name']==initial['name']==setup['name'] and setup['trial']==slot['trial'],'identity')
    derivation=policy['spec']['derivation']
    counts=lambda name:sum(len(get(d/(name+'.json'))['data'][k]) for k in ('exec_rules','file_rules','net_rules'))
    return dict(slot=d.name,version=slot.get('reference',slot['version']),condition=slot['condition'],trial=slot['trial'],
        uid=initial['uid'],node=get(d/'fixture.json')['spec']['nodeName'],boot=setup['worker_boot'],
        container=probe['containerID'].split('//')[1],decision=derivation['decisionHash'],policy=derivation['policyHash'],
        generation=policy['metadata']['generation'],report=found['reports'][-1],calls=1000,verifier=True,
        classification='non_evaluable',non_evaluable=found,valid=False,authorized_and_compliant=False,
        authorized_control=None,before=counts('before'),after=counts('after'))

def evidence(d,out,summary):
    """Witness, agent and cleanup checks of the ordinary path that do not need an activation interval."""
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed')
    pre=get(d/'before.json');post=get(d/'after.json')
    clean_snapshot(pre);clean_snapshot(post);continuity(pre,post)
    slot=get(d/'slot.json')
    markers=Counter(r['marker'] for r in rows(d/'receiver.jsonl') if '/' not in r['marker'])
    require(markers==Counter(slot['name']+'-'+stage+'-'+str(port) for stage in ['before','after'] for port in [32181,32182]),'SC07')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete trial')
    require(get(d/'trace-begin.json')['boot']==get(d/'trace-end.json')['boot']==summary['boot'],'boot mismatch')
    return dict(unresolved_calls=None,missing_post=None),[]
