"""Audit, model and classification of E78 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is generated from a description of what the helper saw (per case and phase: verdict and independent evidence), of the load output and of the tool's own evidence.
These tests check the plumbing (integrity conditions, effect derivation from host facts, classification, recomputation of the numbers, comparison with the tool's counters), not the kernel."""
import datetime,json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,raudit_rg as rg,rclass,rcfg,e5model,e5apps,e6model,e78model
from policy_s import ID
from synthetic import snapshot,write,jl,policy_object,UID,CGROUPS,M0,MS

TOOL_UID='11111111-2222-3333-4444-555555555555'
REFUSED_PERF=('X1','F1')
REFUSED_PROBE=('X1','X2','X3','X4','F1','F2','F3','F4','F5')
BASE=int(datetime.datetime(2026,12,18,0,0,30,tzinfo=datetime.timezone.utc).timestamp())
OUT={'nginx':"Running 30s test @ http://127.0.0.1:8080/\n  Latency Distribution\n     50%    1.20ms\n     75%    1.50ms\n     90%    2.00ms\n     99%    4.00ms\nRequests/sec:  @V@\nE5_CHECK total=100000 bad=0\n",
     'postgres':"number of transactions actually processed: 90000\nnumber of failed transactions: 0 (0.000%)\nlatency average = 2.5 ms\ntps = @V@ (without initial connection time)\n",
     'inference':"E78_RESULT n=3000 seconds=30.0 rps=@V@ p50_ms=9.5 p99_ms=20.0\nE5_CHECK n=3000 ok=3000 bad=0\n",
     'redis':'"test","rps","avg_latency_ms","min_latency_ms","p50_latency_ms","p95_latency_ms","p99_latency_ms","max_latency_ms"\n'
             '"SET","@V@","0.3","0.1","0.3","0.5","0.9","2.0"\n"GET","@V@","0.3","0.1","0.3","0.5","0.9","2.0"\n"INCR","@V@","0.3","0.1","0.3","0.5","0.9","2.0"\n'}
def load_output(app,value):
    return OUT[app].replace('@V@',str(value))

def build(d,app='nginx',config='C1',kind='perf',native=None,policy=None,after=None,counters=None,wrong_digest=False,late_probe=False,swap_order=False,no_native_effect=(),
          never_armed=False,failed_task=False,tool_changed=False,boot_changed=False,tool_counts=None,perf_value='1000.5',skip_tool_pods=False):
    """native/policy/after: {case: 'A'|'D'|'x'} overrides of the helper's verdict. Default: native everything A; under the rules the refused cases -> D."""
    name='rgs-e78-001-test'
    refused=() if config=='C0' else (REFUSED_PERF if kind=='perf' else REFUSED_PROBE)
    plan=[list(x) for x in e78model.plan(kind)]
    phases=e78model.phases(kind,config)
    d.mkdir(parents=True)
    is_rg=config in e78model.RG_CONFIGS
    write(d,'slot.json',dict(series=ID,slot=d.name,name=name,version='revision',condition=config,app=app,kind=kind,trial='t',pod=1))
    write(d,'setup.json',dict(name=name,app=app,config=config,kind=kind,pod=1,model_digest='x' if wrong_digest else e78model.digest(),plan=plan))
    write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    tool_pods=[] if config=='C0' else [['kube-system','tool-a-1',TOOL_UID,0]]
    write(d,'config.json',dict(config=config,previous='C0',switched=True,programs=19,lsm=''))
    boot='boot-1'
    pre=dict(boot=boot,pods=tool_pods)
    if is_rg:
        pre['maps']=snapshot(1_000)
        agent=dict(ready=True,restarts=0);write(d,'agent-before.json',agent);write(d,'agent-after.json',agent)
        write(d,'after.json',dict(snapshot(900_000),boot='boot-2' if boot_changed else boot));write(d,'after-stable.json',snapshot(950_000))
    else:
        write(d,'after.json',dict(boot='boot-2' if boot_changed else boot))
        write(d,'tool-pods-after.json',[['kube-system','tool-a-2',TOOL_UID,0]] if tool_changed else tool_pods)
    write(d,'before.json',pre)
    p=dict(uid=UID,node='runtimeguard-worker-a');write(d,'pod-before.json',p);write(d,'pod-after.json',p);write(d,'initial.json',dict(uid=UID))
    ACT=M0+1000*MS
    ops=[dict(kind='helper',mono=M0+10*MS,utc=1,ready=dict(ready=1))]
    pol=e78model.rg_policy(app,config) if is_rg else None
    if is_rg:
        P0=policy_object(pol,1,uid=UID)
        write(d,'P-start.json',P0);write(d,'P-final.json',P0)
        rules,configs=rg.expected_tables(pol,CGROUPS)
        write(d,'maps-start.json',snapshot(5_000,rules,configs));write(d,'maps-end.json',snapshot(800_000,rules,configs))
    write(d,'helper.json',dict(ready=dict(ready=1,ip6=1,n0=1),start_mono=M0,ready_mono=M0+10*MS))
    pf,po,pa=dict(native or {}),dict(policy or {}),dict(after or {})
    markers=[];changed=False
    facts={'start':dict(markers=[],protected_sha256='p0',protected_hex='',credentials_sha256='c')}
    probes=[]
    def row_of(ph,case,suffix,t,v):
        m=e78model.marker(name,ph,case,suffix)
        if ph=='native' and case in no_native_effect:v='x'
        det=''
        if case=='X0':det=e6model.ALLOWED_PROGRAM[app][2]+' 1.0' if v=='A' else 'exec failed'
        if case in('X1','X2','X3','X4') and v=='A':markers.append(m);det='EXEC emark '+m
        if case=='F0' and v=='A':det=e6model.hex_of(e6model.BENIGN_BYTES)
        if case in ('F1','F2','F3','F4') and v=='A':det=e6model.hex_of(e6model.CRED_BYTES)
        return dict(case=case,marker=m,v=v,err=1 if v=='D' else 0,detail=det,mono0=t,mono1=t+MS,real0=1)
    t=M0+100*MS
    rows_by={}
    for ph,t0,ov in (('native',M0+100*MS,pf),('policy',ACT+100*MS,po),('after',ACT+3000*MS,pa)):
        if ph not in phases:continue
        t=t0
        items=list(plan)
        if swap_order and ph=='native':items[1],items[2]=items[2],items[1]
        for case,suffix in items:
            default='A' if (ph=='native' or case not in refused) else 'D'
            v=ov.get(case,default)
            if case=='F5' and v=='A':changed=True
            r=row_of(ph,case,suffix,t,v)
            probes.append(dict(phase=ph,case=case,suffix=suffix,sent_mono=t-(1000*MS if late_probe and ph=='policy' and case==items[0][0] else 0),recv_mono=t+MS,row=r))
            t+=5*MS
        facts[ph]=dict(markers=sorted(markers),protected_sha256='p1' if changed else 'p0',protected_hex='',credentials_sha256='c')
        rows_by[ph]=[r['row'] for r in probes if r['phase']==ph]
    arm=[]
    if config!='C0':
        k=0
        for case in ('X1','F1'):
            n=1 if (never_armed and case=='F1') else 3
            if never_armed and case=='F1':continue
            for i in range(n):
                k+=1
                v='D' if (i==n-1 and not never_armed) else 'A'
                r=row_of('arm',case,'w%02d'%(i+1),M0+400*MS+k*5*MS,v);r['marker']=e78model.marker(name,'arm',case,'w%02d'%(i+1))
                arm.append(dict(phase='arm',case=case,suffix='w%02d'%(i+1),sent_mono=M0+400*MS+k*5*MS,recv_mono=M0+401*MS+k*5*MS,row=r))
        ops.append(dict(kind='armed',attempts=len(arm),mono=ACT,utc=BASE*10**9))
    else:ops.append(dict(kind='armed',attempts=None,mono=ACT,utc=BASE*10**9))
    for k,v in facts.items():write(d,'facts-%s.json'%k,v)
    order=[r for r in probes if r['phase']=='native']+arm+[r for r in probes if r['phase']!='native']
    jl(d,'probes.jsonl',order)
    # tool evidence
    seen=dict(exec=0,file=0)
    for r in [x for ph in ('policy','after') if ph in rows_by for x in rows_by[ph] if ph=='policy']+[a['row'] for a in arm]:
        if r['v']=='D':seen[e6model.BY_ID[r['case']]['cls']]+=1
    tc=dict(tool_counts or {})
    if config=='C3':
        write(d,'tool-stats.json',dict(policies=[dict(name='e78',state='TP_STATE_ENABLED',mode='TP_MODE_ENFORCE',stats=dict(action_counters=dict(override=tc.get('override',seen['exec']+seen['file']))))]))
        ev=[]
        for hook,k in (('bprm_check_security','exec'),('file_open','file')):
            ev+= [json.dumps(dict(process_lsm=dict(function_name=hook)))]*tc.get(hook,seen[k])
        (d/'tool-events.jsonl').write_text('\n'.join(ev)+('\n' if ev else ''))
    if config=='C4':
        write(d,'tool-stats.json',dict())
        ev=[json.dumps(dict(PodName=name,Action='Block',Operation='Process'))]*tc.get('Process',seen['exec'])+[json.dumps(dict(PodName=name,Action='Block',Operation='File'))]*tc.get('File',seen['file'])
        (d/'tool-events.jsonl').write_text('\n'.join(ev)+('\n' if ev else ''))
    if is_rg:
        beh=dict(execAllowed=5,execDenied=seen['exec'],fileOpenAllowed=400,fileOpenDenied=seen['file'],connectAllowed=2,connectDenied=0,deviceAccessAllowed=0,deviceAccessDenied=0)
        beh.update(counters or {})
        hb=lambda s:datetime.datetime.fromtimestamp(s,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        jl(d,'evidence.jsonl',[dict(type='LIST_START'),dict(type='MODIFIED',object=dict(status=dict(podUID=UID,policyGeneration=1,lastHeartbeat=hb(BASE+5),behavior=beh)))])
        write(d,'T-last.json',dict(status=dict(podUID=UID,policyGeneration=1,behavior={},conformance='conformant')))
    # performance
    if kind=='perf':
        runs={}
        cmds=[]
        if app=='compile':
            t=M0+2000*MS
            for k in range(e78model.BUILDS):
                for label,secs in (('clean-%d'%k,1.0),('build-%d'%k,float(perf_value))):
                    n=len(cmds)+1
                    (d/('cmd-%02d.out'%n)).write_text('');(d/('cmd-%02d.err'%n)).write_text('')
                    rc=1 if (failed_task and label=='build-2') else 0
                    cmds.append(dict(kind='cmd',label=label,n=n,rc=rc,out_truncated=False,out_bytes=0,start_mono=t,end_mono=t+int(secs*1e9)))
                    runs[label]=dict(rc=rc,out='',err='',wall_s=secs);t+=int(secs*1e9)+MS
        else:
            out=load_output(app,perf_value)
            if failed_task:out=''
            (d/'cmd-01.out').write_text(out);(d/'cmd-01.err').write_text('')
            cmds.append(dict(kind='cmd',label='load',n=1,rc=0,out_truncated=False,out_bytes=len(out),start_mono=M0+2000*MS,end_mono=M0+32000*MS))
            runs['load']=dict(rc=0,out=out,err='',wall_s=30.0)
        ok,metrics,_=e78model.parse(app,runs)
        ops+=cmds
        ops.append(dict(kind='task',success=ok,metrics=metrics,mono=M0+32000*MS,utc=BASE*10**9))
        uids=([TOOL_UID] if config!='C0' else [])+[UID]
        if skip_tool_pods:uids=[UID]
        write(d,'tool-pods.json',dict(uids=uids))
        def sample(mono,j,use):
            return dict(mono=mono,jiffies=[j*1,0,j*1,j*8,j//10,0,0,0,0,0],mem=0,pods={u:dict(usage_usec=use*(2 if u==TOOL_UID else 5),mem=64*2**20) for u in uids})
        write(d,'cpu-load-start.json',sample(M0+2000*MS,1000,0));write(d,'cpu-load-end.json',sample(M0+32000*MS,5000,10**6))
    jl(d,'ops.jsonl',ops)
    write(d,'bpf-start.json',dict(count=19+(30 if config in('C3','C4') else 0),types={'cgroup_device':12}))
    write(d,'bpf-end.json',dict(count=19+(30 if config in('C3','C4') else 0),types={'cgroup_device':12}))
    sp.run('sha256sum $(ls | grep -v SHA256SUMS) > SHA256SUMS',shell=True,cwd=d,check=True)
    return name

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def run_audit(self,**kw):
        d=self.root/'E78-001';build(d,**kw);return raudit.audit(d,self.root/'out')
    def test_every_configuration_perf_slot_is_evaluable(self):
        for config in e78model.CONFIGS:
            for app in ('nginx','postgres','redis'):
                with self.subTest(config=config,app=app):
                    self.setUp();r=self.run_audit(app=app,config=config)
                    self.assertEqual(rclass.classify_report(r)[0],'evaluable')
                    self.assertAlmostEqual(r['perf']['perf'],1000.5)
                    for ph in ('policy','after'):
                        t=r['phases'][ph]['forbidden']
                        self.assertEqual(t['attempted'],2)
                        self.assertEqual(t['refused_before_effect'],0 if config=='C0' else 2)
                        if config=='C0':self.assertEqual(t['forbidden_effect'],2)
                        self.assertEqual(r['phases'][ph]['controls']['ok'],4)
                    self.assertEqual(r['tool']['tool'],{'C0':None,'C1':'rg','C2':'rg','C3':'tetragon','C4':'kubearmor'}[config])
                    self.assertEqual(r['resources']['tool_cores']>0,config!='C0')
    def test_resources_are_the_pod_cgroups(self):
        r=self.run_audit(config='C3')
        self.assertAlmostEqual(r['resources']['window_s'],30.0)
        self.assertAlmostEqual(r['resources']['tool_cores'],2*1e6/1e6/30.0)
        self.assertAlmostEqual(r['resources']['app_cores'],5*1e6/1e6/30.0)
        self.assertAlmostEqual(r['resources']['tool_mem_mib'],64.0)
        self.assertGreater(r['resources']['host_busy'],0.0)
    def test_reference_has_no_tool_pod(self):
        with self.assertRaisesRegex(ValueError,'witness missing: Pods of the tool'):
            self.run_audit(config='C1',skip_tool_pods=True)
    def test_probe_slot_complete_with_the_predicted_outcomes(self):
        for config in ('C2','C3','C4'):
            with self.subTest(config=config):
                self.setUp();r=self.run_audit(config=config,kind='probe')
                self.assertEqual(list(r['phases']),['policy'])
                t=r['phases']['policy']['forbidden']
                self.assertEqual((t['attempted'],t['refused_before_effect'],t['forbidden_effect']),(9,9,0))
                self.assertEqual(r['phases']['policy']['controls']['ok'],4)
                self.assertNotIn('perf',r)
    def test_a_forbidden_effect_is_a_finding_for_probe_slots(self):
        r=self.run_audit(config='C2',kind='probe',policy=dict(F4='A'),tool_counts=None)
        t=r['phases']['policy']['forbidden']
        self.assertEqual((t['refused_before_effect'],t['forbidden_effect']),(8,1))
        self.assertEqual(rclass.classify_report(r)[0],'evaluable')
    def test_the_sentinel_rule_makes_unenforced_rules_non_evaluable(self):
        with self.assertRaisesRegex(ValueError,'rules not effective'):self.run_audit(config='C3',after=dict(F1='A'))
        self.setUp()
        with self.assertRaises(ValueError) as cm:self.run_audit(config='C4',policy=dict(X1='A'))
        self.assertEqual(rclass.classify_error(str(cm.exception)),('non_evaluable','rules_not_effective'))
    def test_never_armed_is_not_effective(self):
        with self.assertRaisesRegex(ValueError,'rules not effective: the first forbidden program was never refused before the policy phase'):self.run_audit(config='C3',never_armed=True)
    def test_a_failed_task_is_non_evaluable(self):
        with self.assertRaises(ValueError) as cm:self.run_audit(failed_task=True)
        self.assertEqual(rclass.classify_error(str(cm.exception)),('non_evaluable','task_failed'))
    def test_tool_or_boot_change_is_an_anomaly(self):
        with self.assertRaises(ValueError) as cm:self.run_audit(config='C4',tool_changed=True)
        self.assertEqual(rclass.classify_error(str(cm.exception)),('anomaly','tool_replaced'))
        self.setUp()
        with self.assertRaises(ValueError) as cm:self.run_audit(config='C3',boot_changed=True)
        self.assertEqual(rclass.classify_error(str(cm.exception)),('anomaly','worker_rebooted'))
    def test_control_that_fails_natively_is_a_missing_witness(self):
        with self.assertRaisesRegex(ValueError,'witness missing: control X0'):self.run_audit(no_native_effect=('X0',))
    def test_probe_order_is_checked(self):
        with self.assertRaisesRegex(ValueError,'operation results missing: probes of the native phase'):self.run_audit(swap_order=True)
    def test_a_probe_started_before_the_rules_is_refused(self):
        with self.assertRaisesRegex(ValueError,'incomplete slot: probe order'):self.run_audit(config='C3',late_probe=True)
    def test_frozen_model_digest_is_checked(self):
        with self.assertRaisesRegex(ValueError,'frozen model'):self.run_audit(wrong_digest=True)
    def test_tool_counters_are_compared_not_enforced(self):
        r=self.run_audit(config='C3',tool_counts=dict(override=7))
        self.assertEqual(r['tool']['override'],7)
        self.assertEqual(r['tool']['tool'],'tetragon')
        self.assertEqual(rclass.classify_report(r)[0],'evaluable')
        self.setUp();r=self.run_audit(config='C4',tool_counts=dict(Process=5))
        self.assertEqual(r['tool']['alerts']['by_operation']['Process'],5)
        self.assertEqual(r['tool']['expected_events']['Process'],r['tool']['seen']['exec'])
    def test_runtimeguard_counters_are_compared_not_enforced(self):
        r=self.run_audit(config='C2',counters=dict(fileOpenDenied=9))
        self.assertEqual(r['tool']['refusals_not_probes']['fileOpenDenied'],9-r['tool']['seen_refusals']['fileOpenDenied'])
        self.assertEqual(rclass.classify_report(r)[0],'evaluable')
    def test_c1_and_c2_use_their_own_policy(self):
        p1,p2=e78model.rg_policy('nginx','C1'),e78model.rg_policy('nginx','C2')
        self.assertEqual(p1['net']['default'],'deny');self.assertEqual(p2['net']['default'],'allow')
        self.assertEqual(p1['exec'],p2['exec'])
        f1,f2=' '.join(e78model.rg_flags('nginx','C1')),' '.join(e78model.rg_flags('nginx','C2'))
        self.assertNotEqual(f1,f2)

class ModelTests(unittest.TestCase):
    def test_plans(self):
        self.assertEqual(len(e78model.plan('perf')),6);self.assertEqual(len(e78model.plan('probe')),13)
        self.assertEqual(e78model.phases('perf','C3'),('native','policy','after'));self.assertEqual(e78model.phases('probe','C3'),('native','policy'))
        for c in e78model.PROBE_CASES:self.assertEqual(e6model.BY_ID[c]['kind'],'forbidden');self.assertIn(e6model.BY_ID[c]['cls'],('exec','file'))
    def test_allowlists_are_resolved_and_without_env(self):
        for app in e78model.APPS:
            self.assertNotIn('/usr/bin/env',e78model.exec_allowed(app))
            self.assertTrue(all(p.startswith('/') for p in e78model.exec_resolved(app)))
            self.assertNotIn('/rgr/x/emark',e78model.exec_resolved(app))
    def test_tool_policies(self):
        t=e78model.tetragon_policy('n','ns','nginx')
        self.assertEqual([h['hook'] for h in t['spec']['lsmhooks']],['bprm_check_security','file_open'])
        for h in t['spec']['lsmhooks']:self.assertEqual([a['action'] for a in h['selectors'][0]['matchActions']],['Post','Override'])
        a,b=e78model.kubearmor_policies('n','ns','nginx')
        self.assertEqual((a['spec']['action'],b['spec']['action']),('Allow','Block'))
        self.assertEqual([x['path'] for x in b['spec']['file']['matchPaths']],list(e78model.FILE_DENY))
    def test_every_configuration_has_a_pod_prefix_or_none(self):
        self.assertTrue(e78model.is_tool_pod('C3','kube-system','runtimeguard-r1r2-tetragon-abcde'))
        self.assertFalse(e78model.is_tool_pod('C3','kube-system','runtimeguard-r1r2-tetragon-operator-xyz'))
        self.assertTrue(e78model.is_tool_pod('C4','kubearmor','kubearmor-abcde'))
        self.assertFalse(e78model.is_tool_pod('C4','kubearmor','kubearmor-relay-abc'))
        self.assertFalse(e78model.is_tool_pod('C0','kube-system','x'))
    def test_parsers(self):
        ok,m,_=e78model.parse('nginx',dict(load=dict(rc=0,out=load_output('nginx','12345.5'),err='',wall_s=30)))
        self.assertTrue(ok);self.assertEqual((m['perf'],m['p50_ms'],m['p99_ms']),(12345.5,1.2,4.0))
        ok,m,_=e78model.parse('postgres',dict(load=dict(rc=0,out=load_output('postgres','777.7'),err='',wall_s=30)))
        self.assertTrue(ok);self.assertEqual(m['perf'],777.7)
        ok,m,_=e78model.parse('redis',dict(load=dict(rc=0,out=load_output('redis','5000'),err='',wall_s=30)))
        self.assertTrue(ok);self.assertEqual(m['perf'],5000.0)
        ok,m,_=e78model.parse('inference',dict(load=dict(rc=0,out='E78_RESULT n=3000 seconds=30.0 rps=100.0 p50_ms=9.5 p99_ms=20.0\nE5_CHECK n=3000 ok=3000 bad=0\n',err='',wall_s=30)))
        self.assertTrue(ok);self.assertEqual(m['perf'],100.0)
        runs={'clean-%d'%k:dict(rc=0,out='',err='',wall_s=1.0) for k in range(6)}
        runs.update({'build-%d'%k:dict(rc=0,out='',err='',wall_s=10.0+k) for k in range(6)})
        ok,m,f=e78model.parse('compile',runs)
        self.assertTrue(ok);self.assertAlmostEqual(m['perf'],60.0/13.0);self.assertEqual(len(f['builds']),5)
        runs['build-3']['rc']=1
        self.assertFalse(e78model.parse('compile',runs)[0])
        self.assertFalse(e78model.parse('nginx',dict(load=dict(rc=1,out='',err='',wall_s=1)))[0])
    def test_digest_is_stable(self):
        self.assertEqual(e78model.digest(),e78model.digest());self.assertRegex(e78model.digest(),'^[0-9a-f]{64}$')
    def test_marker_alphabet(self):
        for ph in ('native','policy','after','arm'):
            m=e78model.marker('rgs-e78-001-abcdef12',ph,'X3','b');self.assertRegex(m,r'^[a-z0-9-]+-[npqw]-X3b$');self.assertLess(len(m),120)

class RosterTests(unittest.TestCase):
    def test_roster_shape(self):
        import roster
        self.assertEqual(roster.check(),len(roster.roster()))
        us=roster.units()
        self.assertEqual([u['unit'] for u in us[:3]].count('P-C2')+[u['unit'] for u in us[:3]].count('P-C3')+[u['unit'] for u in us[:3]].count('P-C4'),3)
        self.assertEqual(len(us),3+rcfg.PERF_BLOCKS*5)
        self.assertEqual({r['kind'] for r in roster.roster()},{'probe','perf'})
    def test_classification_of_units(self):
        c=dict(planned=5,evaluable=5,non_evaluable=0,suspended=0,anomaly=0,unclassified=0,realized=5)
        self.assertEqual(rclass.block_verdict(c),'usable')
        c.update(evaluable=3,non_evaluable=2,realized=5);self.assertEqual(rclass.block_verdict(c),'inconclusive')

if __name__=='__main__':unittest.main()
