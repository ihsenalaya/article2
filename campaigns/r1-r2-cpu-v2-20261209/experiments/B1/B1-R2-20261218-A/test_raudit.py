"""Audit, model and classification of B1 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is generated from a description of what the generator did, of the node counters and of what the signed reports say. These tests check the plumbing (integrity conditions, accounting
of the counters, expected conformance of each window, classification of the failures), not the kernel."""
import hashlib,json,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,raudit_rg as rg,rclass,rcfg,b1model
from policy_s import ID
from synthetic import snapshot,write,policy_object,UID,CGROUPS

AGENT_UID='99999999-8888-7777-6666-555555555555'
IMAGES=json.loads((here/'images.json').read_bytes())
OFF=7                                       # opens of the exec chain of the generator, besides its own opens
BOOT='boot-1'

def rategen(attempted,failed=0,rate=0,seconds=10,procs=1,errno=0):
    return json.dumps(dict(rategen=1,attempted=attempted,failed=failed,rate=rate,seconds=seconds,processes=procs,elapsed_ns=seconds*10**9,first_errno=errno))+'\n'
def verifier(conformance,drop):
    complete=conformance!='incomplete'
    checks=[dict(name=n,passed=True,message='ok') for n in ('signature-algorithm','signature','policy-ref','pod-uid')]+[dict(name='observation-completeness',passed=complete,message='conformance="%s" eventsDroppedSinceLastEvidence=%d'%(conformance,drop))]
    ac=b1model.AUTHORIZED_AND_COMPLIANT[conformance]
    valid=b1model.VALID[conformance]
    return dict(rc=0 if valid else 1,verdict=dict(valid=valid,checks=checks,authorized_and_compliant=ac))
def jl(d,name,rows):(d/name).write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows))

def build(d,kind='ladder',level='L5',rate=100000,arm='revision',drop=0,conformance=None,violation=None,gap=False,boot_changed=False,agent_changed=False,wrong_policy=False,refused=True,delivered=1.0,
          counters_broken=False,trace_extra=None,verifier_bad=False,skip=()):
    """drop: events dropped in the load; conformance: override of the conformance of the `during` report (to produce a finding); violation: override of the recorded violation."""
    name='rgs-b1-001-test'
    plan=b1model.slot_plan(kind,level,rate)
    mode='enforce'
    d.mkdir(parents=True)
    write(d,'slot.json',dict(series=ID,slot=d.name,name=name,version=arm,condition=level,config='B1',app=b1model.APP,kind=kind,trial='t',pod=1,rate=rate,agent_mode=mode))
    write(d,'setup.json',dict(name=name,config='B1',kind=kind,condition=level,rate=rate,mode=mode,pod=1,procs=1,model_digest=b1model.digest(),plan=plan))
    write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    write(d,'config.json',dict(cpus=dict(online='0-7',nproc=2,slices={s:'0-1' for s in ('init.scope','system.slice','user.slice','kubepods.slice')}),agent=dict(uid=AGENT_UID,image=IMAGES[arm+'-agent'],restarts=0),
                              ring=dict(events=dict(type='ringbuf',max_entries=1048576,id=1),event_counters=dict(type='percpu_array',max_entries=4,id=2)),programs=29))
    write(d,'before.json',dict(boot=BOOT,maps=snapshot(1_000)))
    write(d,'after.json',dict(snapshot(900_000),boot='boot-2' if boot_changed else BOOT));write(d,'after-stable.json',snapshot(950_000))
    agent=dict(uid=AGENT_UID,ready=True,restarts=0,image=IMAGES[arm+'-agent']);write(d,'agent-before.json',agent);write(d,'agent-after.json',dict(agent,restarts=1) if agent_changed else agent)
    p=dict(uid=UID,node='runtimeguard-worker-a');write(d,'pod-before.json',p);write(d,'pod-after.json',p);write(d,'initial.json',dict(uid=UID))
    pol=b1model.rg_policy(mode)
    P0=policy_object(pol,1,uid=UID)
    if wrong_policy:P0['spec']['exec']['allowedPaths']=['/bin/sleep']
    write(d,'P-start.json',P0);write(d,'P-final.json',P0)
    rules,configs=rg.expected_tables(pol,CGROUPS)
    write(d,'maps-start.json',snapshot(5_000,rules,configs));write(d,'maps-end.json',snapshot(800_000,rules,configs))
    mixed=plan['violation']
    attempted=0 if plan['target'] is None else int(delivered*(rate*b1model.LOAD_S if rate else 5_000_000))
    iterations=int(delivered*(rate*b1model.LOAD_S if rate else 5_000_000))
    ops=[]
    n=0
    if mixed:
        n+=1;(d/('cmd-%02d.out'%n)).write_text(rategen(1,1 if refused else 0,1,1,1,1 if refused else 0));(d/('cmd-%02d.err'%n)).write_text('')
        ops.append(dict(kind='cmd',n=n,label='violation',rc=1 if refused else 0,out_bytes=1,err_bytes=0,out_truncated=False,start_mono=0,end_mono=1))
        ops.append(dict(kind='violation',rc=1))
    if plan['device']=='plain':
        n+=1;(d/('cmd-%02d.out'%n)).write_text(rategen(iterations,0,rate));(d/('cmd-%02d.err'%n)).write_text('')
        ops.append(dict(kind='cmd',n=n,label='load',rc=0,out_bytes=1,err_bytes=0,out_truncated=False,start_mono=0,end_mono=1))
    else:
        (d/'cmd-load.out').write_text('sleep: Operation not permitted\n'+rategen(iterations,0,rate));ops.append(dict(kind='cmd',n=0,label='load',rc=0,out_bytes=1,err_bytes=0,out_truncated=False,start_mono=0,end_mono=1))
    ops.append(dict(kind='load',rc=0,rate=rate,procs=1))
    jl(d,'ops.jsonl',ops)
    execs=2 if mixed else 1
    viol=1 if mixed else 0
    gen=attempted+viol+execs+OFF
    emitted=gen-drop
    base=dict(generated=1000,emitted=1000,dropped=0,lsm_hook_entered=5000,boot=BOOT)
    def c(g,e,x,lsm):return dict(boot=BOOT,generated=base['generated']+g,emitted=base['emitted']+e,dropped=x,lsm_hook_entered=lsm,mono=1,utc=1)
    write(d,'counters-idle.json',c(0,0,0,5000));write(d,'counters-start.json',c(0,0,0,5100))
    end=c(gen,emitted-(1 if counters_broken else 0),drop,9000);write(d,'counters-end.json',end);write(d,'counters-settled.json',end)
    opens=emitted-execs-viol
    loss_during=drop>0
    viol_rec=bool(mixed) if violation is None else violation
    conf=[]
    seq=10
    cum_drop=3_000_000
    wins=plan['windows']
    reports={}
    for w in wins:
        has_loss=loss_during and w=='during'
        beh={}
        if w!='before':
            beh=dict(execAllowed=execs,fileOpenAllowed=opens)
            if viol_rec:beh['fileOpenDenied']=viol
        c_=conformance if (conformance and w=='during') else b1model.expected(has_loss,viol_rec and w!='before',arm)
        seq+=2 if (gap and w=='after') else 1
        if has_loss:cum_drop+=drop
        st=dict(podUID=UID,policyGeneration=1,evidenceSequence=seq,conformance=c_,behavior=beh,dropCount=cum_drop,lastHeartbeat='2026-12-18T10:00:00Z')
        if has_loss:st['eventsDroppedSinceLastEvidence']=drop
        if w in skip:continue
        write(d,'T-%s.json'%w,dict(status=st))
        v=verifier(c_,drop if has_loss else 0)
        if verifier_bad:v['verdict']['checks'][1]['passed']=False
        write(d,'V-%s.json'%w,v)
    jif=lambda busy:[1000+busy,0,200,100000+busy*5,500,0,40,0,0,0]
    pods=lambda u:{AGENT_UID:dict(usage_usec=u,user_usec=u//2,system_usec=u//2,mem=90*2**20,procs=0)}
    write(d,'cpu-load-start.json',dict(mono=0,jiffies=jif(0),pods=pods(1_000_000)));write(d,'cpu-load-end.json',dict(mono=12*10**9,jiffies=jif(600),pods=pods(1_000_000+6_000_000)))
    if kind=='attribution':
        rows=[dict(t=i,pid=500,tid=500,comm='rategen',sc='openat',cg='x') for i in range(attempted)]
        if arm=='revision' and level!='A3':rows+=[dict(t=i,pid=400,tid=400,comm='runc:[2:INIT]',sc='openat',cg='x') for i in range(18)]+[dict(t=1,pid=401,tid=401,comm='touch',sc='open',cg='x')]
        if trace_extra:rows+=[dict(t=1,pid=9,tid=9,comm=trace_extra,sc='openat',cg='x')]
        jl(d,'trace-trace.jsonl',rows)
        write(d,'trace-trace-meta.json',dict(rows=len(rows),meta=dict(ready_seen=4,pod_rows=len(rows),node_rows=len(rows)+10,unparsed_lines=0,version='perf',marks=[dict(name='trigger',mono=1),dict(name='end-load',mono=2)])))
        if plan['trigger']=='host':write(d,'gate-gate.json',dict(created=True))
    (d/'SHA256SUMS').write_text(''.join(hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.name+'\n' for f in sorted(d.iterdir())))

class Audit(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def run_slot(self,**kw):
        d=self.root/'slot';build(d,**kw)
        return raudit.audit(d,self.root/'out')
    def test_ladder_without_loss(self):
        r=self.run_slot()
        self.assertEqual({w:v['conformance'] for w,v in r['windows'].items()},dict(before='conform',during='conform',after='conform'))
        self.assertTrue(r['counters']['identity_holds']);self.assertEqual(r['findings'],[]);self.assertEqual(r['accounting']['off_target_events'],OFF)
        self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
    def test_ladder_with_loss_is_incomplete(self):
        r=self.run_slot(rate=0,level='L10',drop=2_000_000)
        self.assertEqual(r['windows']['during']['conformance'],'incomplete');self.assertFalse(r['windows']['during']['verifier']['valid'])
        self.assertEqual(r['windows']['after']['conformance'],'conform')
        self.assertTrue(r['accounting']['dropped_equals_report'] and r['accounting']['report_equals_emitted'] and r['accounting']['drop_count_equals_report']);self.assertEqual(r['findings'],[])
        self.assertGreater(r['counters']['loss_fraction'],0)
    def test_mixed_priority_of_the_violation(self):
        r=self.run_slot(kind='mixed',level='M',rate=0,drop=1_500_000)
        self.assertEqual([r['windows'][w]['conformance'] for w in ('before','during','after')],['conform','violation','violation'])
        self.assertTrue(r['windows']['during']['verifier']['valid']);self.assertFalse(r['windows']['during']['verifier']['authorized_and_compliant']);self.assertEqual(r['findings'],[])
    def test_mixed_under_the_unfixed_agent_is_masked(self):
        r=self.run_slot(kind='mixed',level='M',rate=0,arm='unfixed',drop=1_500_000)
        self.assertEqual([r['windows'][w]['conformance'] for w in ('before','during','after')],['conform','incomplete','violation']);self.assertEqual(r['findings'],[])
    def test_unexpected_conformance_is_a_finding_not_an_exclusion(self):
        r=self.run_slot(kind='mixed',level='M',rate=0,drop=1_500_000,conformance='incomplete')
        self.assertTrue(any('window during' in f for f in r['findings']));self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
    def test_broken_counter_identity_is_a_finding(self):
        r=self.run_slot(counters_broken=True)
        self.assertFalse(r['counters']['identity_holds']);self.assertTrue(any('Generated' in f for f in r['findings']))
    def test_attribution_trace(self):
        a2=self.run_slot(kind='attribution',level='A2',rate=100)
        self.assertEqual(a2['trace']['by_thread'],{'rategen':1000,'runc:[2:INIT]':18,'touch':1});self.assertEqual(a2['accounting']['trace_off_target'],19);self.assertTrue(a2['accounting']['trace_generator_equals_attempted'])
        self.assertEqual([w for w in a2['windows']],['during','after'])
    def test_attribution_control_without_target(self):
        r=self.run_slot(kind='attribution',level='A1',rate=100)
        self.assertEqual(r['load']['attempted'],0);self.assertEqual(r['load']['iterations'],1000)
    def test_host_trigger_has_no_exec_chain(self):
        d=self.root/'a3';build(d,kind='attribution',level='A3',rate=100)
        r=raudit.audit(d,self.root/'out3');self.assertEqual(r['accounting']['trace_off_target'],0)
    # --- the failures: the sentences are the ones rclass classifies
    def fails(self,message,cls,reason,**kw):
        with self.assertRaisesRegex(ValueError,message) as ctx:self.run_slot(**kw)
        self.assertEqual(rclass.classify_error(str(ctx.exception)),(cls,reason))
    def test_worker_reboot(self):self.fails('worker boot changed','anomaly','worker_rebooted',boot_changed=True)
    def test_agent_replaced(self):self.fails('agent changed','anomaly','agent_replaced',agent_changed=True)
    def test_policy_not_the_expected_one(self):self.fails('rule tables differ','non_evaluable','rules_not_confirmed',wrong_policy=True)
    def test_load_not_delivered(self):self.fails('offered load not delivered','non_evaluable','task_failed',delivered=0.5)
    def test_gap_between_reports(self):self.fails('report is missing','non_evaluable','witness_missing',gap=True)
    def test_verifier_rejects_a_report(self):self.fails('external verifier rejected','non_evaluable','witness_missing',verifier_bad=True)
    def test_forbidden_open_not_refused(self):self.fails('forbidden open was not refused','non_evaluable','witness_missing',kind='mixed',level='M',rate=0,refused=False)
    def test_missing_report_file(self):
        with self.assertRaises(FileNotFoundError) as ctx:self.run_slot(skip=('after',))
        self.assertEqual(rclass.classify_error('FileNotFoundError: '+str(ctx.exception)),('non_evaluable','export_missing'))

class Model(unittest.TestCase):
    def test_roster_and_levels(self):
        rows=b1model.rows()
        self.assertEqual(len([r for r in rows if r['kind']=='ladder']),len(b1model.LEVELS)*b1model.REPEATS)
        self.assertEqual(len([r for r in rows if r['kind']=='attribution']),len(b1model.ATTRIBUTION)*b1model.ATTRIBUTION_REPEATS)
        self.assertEqual({(r['kind'],r['version']) for r in rows if r['kind']=='mixed'},{('mixed','revision'),('mixed','unfixed')})
        self.assertEqual(b1model.rows()[0]['slot'],'B1-001')
    def test_expected_conformance(self):
        e=b1model.expected
        self.assertEqual((e(False,False),e(True,False),e(False,True),e(True,True)),('conform','incomplete','violation','violation'))
        self.assertEqual((e(True,True,'unfixed'),e(False,True,'unfixed'),e(True,False,'unfixed')),('incomplete','violation','incomplete'))
    def test_policy_and_flags(self):
        self.assertEqual(b1model.rg_flags('enforce')[0],'--exec-enforcement-mode=enforce')
        allowed=b1model.rg_policy()['exec']['allowed']
        self.assertIn(b1model.GENERATOR,allowed);self.assertIn(b1model.BUSYBOX,allowed)
    def test_generator_output_and_identity(self):
        g=b1model.parse_rategen('noise\n'+rategen(1000,0,100))
        self.assertEqual(g['attempted'],1000);self.assertAlmostEqual(b1model.achieved_rate(g),100.0)
        self.assertEqual(b1model.identity(dict(generated=1,emitted=1,dropped=0),dict(generated=11,emitted=8,dropped=3)),(True,dict(generated=10,emitted=7,dropped=3)))
        self.assertFalse(b1model.identity(dict(generated=0,emitted=0,dropped=0),dict(generated=5,emitted=3,dropped=1))[0])

class Classes(unittest.TestCase):
    def test_every_error_is_classified(self):
        self.assertEqual(rclass.classify_error('x',started=False),('suspended','start_failed'))
        self.assertEqual(rclass.classify_error('something unforeseen')[0],'unclassified')
    def test_started_means_policy_active(self):
        self.assertTrue(rclass.started([dict(kind='policy_active')]));self.assertFalse(rclass.started([dict(kind='cmd')]))

if __name__=='__main__':unittest.main()
