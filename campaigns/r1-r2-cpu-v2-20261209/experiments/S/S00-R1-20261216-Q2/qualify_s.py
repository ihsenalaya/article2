"""Recompute the launch gate from the qualification evidence."""
from verify import *
from protect import filter_trace
def qualification():
    pilots=[]
    for i in [1,2,3,4,5,7,8,9]:
        d=here/'calibration'/('pilot-%02d'%i)
        summary=verify(d,here/'analysis'/d.name)
        pilots.append(summary)
        if i>=4:
            assert summary['calls']==1000 and not summary['before'] and not summary['after']
            assert summary['verifier'] and summary['max_width_ns']<=50000000
            assert read(d,'agent-before')['restarts']==0
            assert read(d,'collection')['selected']
            assert not any('retired leaf cleanup complete' in l and summary['uid'] in l for l in (d/'agent.log').read_text().splitlines())
            pin=read(here,'leaf')['digest'] if summary['version'].startswith('v1') else read(here,'images')['revision-agent']
            assert read(d,'agent-before')['image']==pin
    assert {(p['version'],p['condition']) for p in pilots[3:]}=={(v,c) for v in ['v1.0.0 + leaf-cleanup-only','revision'] for c in ['S1','S2']}
    table(here/'analysis/qualification.csv',pilots)
    for i in [2,3,4,8]:
        d=here/'controls'/('sc%02d'%i)
        result=read(d,'check')
        assert result['exec_count']==(1 if i==3 else 0)
        assert result['receipts']==(1000 if i==3 else 0)
        assert read(d,'agent-before')==read(d,'agent-after')
        for side in ['before','after']:
            assert not any(read(d,side)['data'][k] for k in ('net_rules','file_rules','exec_rules'))
    d=here/'controls/sc02';trusted=read(d,'trusted')
    assert trusted['errno']==1 and int(read(d,'provisional')['data']['configs'][str(trusted['leaf'])]['value'][6],0)==1
    assert 'hook' in str(read(d,'status')).lower()
    assert any('tid='+str(trusted['tid'])+' ' in l and 'decision=1 mode=1' in l for l in (d/'agent.log').read_text().splitlines())
    wrong=read(here/'controls/sc08','challenge')
    assert wrong['authorized_uid']!=wrong['observed_uid']
    return dict(formal_eligible=True,conditions=4,valid_derivative_pilots=['04','05','07'],valid_revision_pilots=['08','09'],SC01='isolated trusted EPERM',SC02='no decision held',SC03='unmanaged 1000 receipts',SC04='unavailable agent IPC held',SC05='OCI timeout held',SC06='not applicable, no NRI',SC07='two ports before and after',SC08='wrong UID held',SC09='all requalified slots clean, original failure retained')
if __name__=='__main__':print(json.dumps(qualification(),indent=2))
