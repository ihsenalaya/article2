"""Audit, classification and roster of R on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py"""
import json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,rcfg,roster,rexec
from policy_s import ID

TRIAL='0123456789abcdef0123456789abcdef'
NAME='rgr-r001-test'
OFFSET=700_000_000_000      # worker CLOCK_MONOTONIC minus pilot CLOCK_MONOTONIC
S=10**9
T0=100*S                     # pilot instant of the first grid attempt
REQ=T0+60*S                  # revocation request begin (index 120)

def snapshot(start,boot='boot-1'):
    return dict(start=start,end=start+1000,boot=boot,maps=dict(a=1),hooks=dict(lsm_exec=1,lsm_connect=2,lsm_file_open=3),
        data=dict(exec_rules=[],file_rules=[],net_rules=[],configs=[],all_configs=[dict(value=['0x01','0x00','0x00','0x00','0x00','0x00','0x01','0x00'])]))

def write(d,name,data):
    (d/name).write_text(json.dumps(data,indent=1)+'\n')
def jl(d,name,rows):
    (d/name).write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows))

def build(d,denial=None,observed_after_ms=None,anchor_gap=False,allowed_after_denial=False,drop_pre=0,bad_witness=False,omit_stage=False,via='poll'):
    """Synthetic slot. `denial` is the number of attempts after the request before the first denial (None: never denied)."""
    d.mkdir(parents=True)
    write(d,'slot.json',dict(series=ID,slot=d.name,trial=TRIAL,name=NAME,version='revision',condition='poll-500',poll_ms=500,watch=0))
    write(d,'setup.json',dict(worker_boot='wb-1'))
    write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True,grid_rows=300))
    agent=dict(ready=True,restarts=0,id='a');write(d,'agent-before.json',agent);write(d,'agent-after.json',agent)
    pod=dict(uid='pu',node='runtimeguard-worker-a');write(d,'pod-before.json',pod);write(d,'pod-after.json',pod)
    write(d,'before.json',snapshot(1_000));write(d,'maps-before.json',snapshot(10_000));write(d,'maps-after.json',snapshot(20_000))
    write(d,'after.json',snapshot(30_000));write(d,'after-stable.json',snapshot(40_000))
    attempts=[];received=[]
    for i in range(rcfg.SAMPLES):
        due=T0+i*500_000_000+OFFSET
        ok=True;errno=0
        if denial is not None and i>=120+denial:
            ok=False;errno=1
            if allowed_after_denial and i==120+denial+3:ok,errno=True,0
        marker='rgr-%s-%03d'%(TRIAL[:12],i)
        attempts.append(dict(kind='attempt',i=i,due=due,start=due+50_000,end=due+400_000 if ok else due+120_000,errno=errno,ok=ok,marker=marker,message='x'))
        if ok or (bad_witness and i==130):received.append(dict(port=32182,mono=due+S,marker=marker))   # a denied attempt the receiver saw
    if drop_pre:
        for r in attempts[:drop_pre]:r['ok']=False;r['errno']=111;received=[x for x in received if x['marker']!=r['marker']]
    jl(d,'grid.jsonl',[dict(kind='ready',ready=True),dict(kind='command',pilot_sent=T0-4*S,pilot_sent_end=T0-4*S+10**6,pilot_reply=T0-4*S+3*10**6)]+attempts+[dict(kind='end',done=True,mono=T0+241*S//2)])
    jl(d,'receiver.jsonl',received)
    write(d,'revoke.json',dict(rc=0,request_begin=REQ,request_end=REQ+30_000_000,planned_mono=REQ))
    anchors=[];t=T0-40*S;n=0
    while t<T0+130*S:
        if anchor_gap and T0+61*S<t<T0+66*S:t+=25_000_000;continue   # five seconds without exchange around the first denial
        anchors.append(dict(status='observed',sample=n,t1=dict(monotonic_ns=t),t2=dict(monotonic_ns=t+500_000+OFFSET),
            t3=dict(monotonic_ns=t+510_000+OFFSET),t4=dict(monotonic_ns=t+1_100_000)))
        t+=25_000_000;n+=1
    jl(d,'anchors.jsonl',anchors)
    write(d,'initial.json',dict(uid='pu'));write(d,'P-before.json',dict(status=dict(appliedCgroupIDs=['12878'])))
    key='run-'+NAME+'/'+NAME
    log=['time=2026-12-17T06:00:00.000Z level=INFO msg="startup plan" policy=other/x leaf=1']
    if denial is not None and not omit_stage:
        seen=REQ+int((denial*500-300 if denial else 100)*1e6)+OFFSET
        log.append('time=x level=INFO msg="R observation" policy=%s via=%s uid=pu observed_ns=%d'%(key,via,seen))
        log.append('time=x level=INFO msg="R leaf" policy=%s via=%s leaf=12878 from_ns=%d clean_ns=%d ok=true already_denied=false'%(key,via,seen+200_000,seen+400_000))
        log.append('time=x level=INFO msg="R observation" policy=%s via=poll uid=pu observed_ns=%d'%(key,seen+S))
    (d/'agent.log').write_text('\n'.join(log)+'\n')
    ok_v=dict(valid=True,authorized_and_compliant=True,checks=[dict(name='signature',passed=True)])
    old=dict(valid=True,authorized_and_compliant=False,checks=[dict(name='fresh',passed=False)])
    jl(d,'verdicts.jsonl',[dict(label='before',rc=0,verdict=ok_v,begin_mono=1,end_mono=2),
        dict(label='old-8s',rc=0,verdict=old,begin_mono=3,end_mono=4),dict(label='later',rc=0,verdict=dict(valid=True,authorized_and_compliant=False,checks=[]),begin_mono=5,end_mono=6)])
    write(d,'T-after.json',dict(status=dict(evidenceSequence=9,authorizationState='revoked',revokedAt='x',lastAuthorizationSync='y',conformance='non_compliant')))
    files=sorted(p.name for p in d.iterdir())
    out=sp.run(['sha256sum']+files,cwd=d,capture_output=True,check=True).stdout
    (d/'SHA256SUMS').write_bytes(out)

class Audit(unittest.TestCase):
    def run_slot(self,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)/'R-001';build(d,**kw)
        return raudit.audit(d,Path(tmp.name)/'out'),Path(tmp.name)/'out'

    def test_denied(self):
        r,out=self.run_slot(denial=6)
        self.assertEqual(r['outcome'],'denied');self.assertEqual(r['first_denied_index'],126);self.assertEqual(r['last_success_index'],125)
        self.assertEqual(r['post_other_errors'],0);self.assertTrue(r['pre_attempts']>=100)
        lo,hi=r['delays_ms']['first_denied']
        # The 126th attempt starts 3 s after the request; the first denied attempt is bracketed within a few tens of ms.
        self.assertTrue(2900<lo<3100 and lo<hi and hi-lo<150,(lo,hi))
        self.assertIn('observed',r['delays_ms']);self.assertEqual(r['stage_via'],'poll')
        self.assertEqual(r['verdict_old']['old-8s']['failed'],['fresh'])
        self.assertTrue((out/'timeline.csv').read_text().startswith('stage,'))
        self.assertEqual(rclass.classify_report(r),('evaluable','denied'))

    def test_no_denial(self):
        r,_=self.run_slot(denial=None)
        self.assertEqual(r['outcome'],'no_denial');self.assertIsNone(r['first_denied_index']);self.assertEqual(r['delays_ms'],{})
        self.assertEqual(rclass.classify_report(r),('evaluable','no_denial'))

    def test_error_classes(self):
        def err(**kw):
            try:self.run_slot(**kw)
            except Exception as e:return rclass.classify_error(str(e))
            self.fail('no error')
        self.assertEqual(err(denial=6,allowed_after_denial=True),('anomaly','allowed_after_denial'))
        self.assertEqual(err(denial=6,omit_stage=True),('non_evaluable','stage_missing'))
        self.assertEqual(err(denial=6,bad_witness=True),('non_evaluable','witness_mismatch'))
        self.assertEqual(err(denial=None,drop_pre=30),('non_evaluable','baseline_not_allowed'))
        self.assertEqual(err(denial=6,anchor_gap=True),('non_evaluable','clock_bound'))

    def test_classify_unknown_and_suspended(self):
        self.assertEqual(rclass.classify_error('KeyError: zzz'),('unclassified','KeyError: zzz'))
        self.assertEqual(rclass.classify_error('anything',started=False),('suspended','start_failed'))

class Roster(unittest.TestCase):
    def test_plan(self):
        rows=roster.roster()
        self.assertEqual(len(rows),240)
        units=roster.units()
        self.assertEqual(len(units),20)
        by=roster.by_unit()
        for u in units:
            members=by[u['unit']]
            self.assertEqual(len(members),12)
            self.assertEqual(len({(m['version'],m['condition']) for m in members}),12)

    def test_block_verdict(self):
        mk=lambda **k:dict(rclass.tally([dict(**{'class':c,'reason':'x'}) for c in k['cls']]))
        c=mk(cls=['evaluable']*12);self.assertEqual(rclass.block_verdict(c),'usable')
        c=mk(cls=['evaluable']*9+['non_evaluable']*3);self.assertEqual(rclass.block_verdict(c),'inconclusive')
        c=mk(cls=['evaluable']*10+['non_evaluable']*2);self.assertEqual(rclass.block_verdict(c),'usable')
        c=mk(cls=['evaluable']*11+['anomaly']);self.assertEqual(rclass.block_verdict(c),'held')

if __name__=='__main__':unittest.main()
