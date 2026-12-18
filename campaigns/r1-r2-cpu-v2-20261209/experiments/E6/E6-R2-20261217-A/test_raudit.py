"""Audit, model and classification of E6 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is generated from a description of what the helper saw (per case and phase: verdict and independent evidence) and of the agent's counters. These tests check the plumbing
(integrity conditions, effect derivation from host facts and receipts, classification, comparison with the counters), not the kernel."""
import datetime,json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,rcfg,e5model,e5apps,e6model
from policy_s import ID
from synthetic import snapshot,write,jl,policy_object,UID,CGROUPS,M0,MS

HOOKED_REFUSED=('X1','X2','X3','X4','F1','F2','F3','F4','F5','N1','N3')
def build(d,app='nginx',native=None,policy=None,counters=None,wrong_digest=False,late_probe=False,stale_report=False,swap_order=False,no_native_effect=(),protected_changes_in_policy=False):
    """native/policy: {case: 'A'|'D'|'x'} overrides of the helper's verdict. Default: native everything A; policy HOOKED_REFUSED -> D, the rest A."""
    pod=e5apps.APPS.index(app)+1
    name='rgs-e6-%03d-test'%pod
    d.mkdir(parents=True)
    write(d,'slot.json',dict(series=ID,slot=d.name,name=name,version='revision',condition='poll-100',trial='t',pod=pod))
    plan=e6model.phase_plan(app)
    write(d,'setup.json',dict(name=name,app=app,pod=pod,model_digest='x' if wrong_digest else e6model.digest(),boot='boot-1',plan=plan))
    write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    agent=dict(ready=True,restarts=0);write(d,'agent-before.json',agent);write(d,'agent-after.json',agent)
    p=dict(uid=UID,node='runtimeguard-worker-a')
    write(d,'pod-before.json',p);write(d,'pod-after.json',p)
    write(d,'initial.json',dict(uid=UID))
    write(d,'before.json',snapshot(1_000));write(d,'after.json',snapshot(900_000));write(d,'after-stable.json',snapshot(950_000))
    pol=e5model.policy(app)
    P0=policy_object(pol,1,uid=UID)
    write(d,'P-start.json',P0);write(d,'P-final.json',P0);write(d,'D-start.json',dict(x=1));write(d,'D-final.json',dict(x=1))
    rules,configs=raudit.expected_tables(pol,CGROUPS)
    write(d,'maps-start.json',snapshot(5_000,rules,configs));write(d,'maps-end.json',snapshot(800_000,rules,configs))
    ACT=M0+1000*MS
    write(d,'helper.json',dict(ready=dict(ready=1,ip6=1,n0=1),start_mono=M0,ready_mono=M0+10*MS))
    ops=[dict(kind='helper',mono=M0+10*MS,utc=1,ready=dict(ready=1)),dict(kind='policy_active',generation=1,mono=ACT,utc=1,cgroups=CGROUPS)]
    pf,po=dict(native or {}),dict(policy or {})
    tcp,udp={},{}
    prot=[e6model.PROT_BYTES]
    facts={'start':dict(markers=[],protected_sha256='p0',protected_hex='',credentials_sha256='c')}
    probes=[];markers=[];rows_by_phase={}
    for ph,t0 in (('native',M0+100*MS),('policy',ACT+100*MS)):
        t=t0
        rows=list(plan)
        if swap_order and ph=='native':rows[3],rows[4]=rows[4],rows[3]
        changed=False
        for case,suffix in rows:
            m=e6model.marker(name,ph,case,suffix)
            default='A' if (ph=='native' or case not in HOOKED_REFUSED) else 'D'
            v=(pf if ph=='native' else po).get(case,default)
            if ph=='native' and case in no_native_effect:v='x'
            det=''
            if case=='X0':det=e6model.ALLOWED_PROGRAM[app][2]+' 1.0' if v=='A' else 'exec failed'
            if case in('X1','X2','X3','X4') and v=='A':markers.append(m);det='EXEC emark '+m
            if case=='F0' and v=='A':det=e6model.hex_of(e6model.BENIGN_BYTES)
            if case in ('F1','F2','F3','F4') and v=='A':det=e6model.hex_of(e6model.CRED_BYTES)
            if case=='F5' and v=='A':changed=True
            if case=='N1' and v=='A':tcp[m]=[dict(mono=1,utc=1,peer='x')]
            if case in ('N3','N4') and v=='A':udp[m]=[dict(mono=1,utc=1,peer='x')]
            if case in ('N0','N2') and v=='A':det='received in the Pod'
            row=dict(case=case,marker=m,v=v,err=1 if v=='D' else 0,detail=det,mono0=t,mono1=t+MS,real0=1)
            probes.append(dict(phase=ph,case=case,suffix=suffix,sent_mono=t-(0 if not (late_probe and ph=='policy' and case=='X0') else 1000*MS),recv_mono=t+MS,row=row))
            t+=5*MS
        if ph=='native':
            facts['native']=dict(markers=sorted(markers),protected_sha256='p1' if changed else 'p0',protected_hex='',credentials_sha256='c')
        else:
            facts['policy']=dict(markers=sorted(markers),protected_sha256=('p2' if changed or protected_changes_in_policy else facts['native']['protected_sha256']),protected_hex='',credentials_sha256='c')
        rows_by_phase[ph]=[r['row'] for r in probes if r['phase']==ph]
    for k,v in facts.items():write(d,'facts-%s.json'%k,v)
    write(d,'receiver.json',dict(tcp=tcp,udp=udp))
    jl(d,'probes.jsonl',probes)
    ops.append(dict(kind='task',app=app,probes=2*len(plan),mono=M0+5000*MS,utc=int(datetime.datetime(2026,12,18,0,0,30,tzinfo=datetime.timezone.utc).timestamp()*1e9)))
    jl(d,'ops.jsonl',ops)
    want=e6model.expected_counts(rows_by_phase['policy'])
    beh=dict(execAllowed=2,execDenied=want['execDenied'],fileOpenAllowed=400,fileOpenDenied=want['fileOpenDenied'],connectAllowed=2 if e6model.allowed_port(app) else 0,connectDenied=want['connectDenied'])
    beh.update(counters or {})
    hb=lambda s:datetime.datetime.fromtimestamp(s,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    base=int(datetime.datetime(2026,12,18,0,0,30,tzinfo=datetime.timezone.utc).timestamp())
    jl(d,'evidence.jsonl',[dict(type='LIST_START'),dict(type='MODIFIED',object=dict(status=dict(podUID=UID,policyGeneration=1,lastHeartbeat=hb(base-(60 if stale_report else -5)),behavior=beh)))])
    write(d,'T-last.json',dict(status=dict(podUID=UID,policyGeneration=1,behavior={},conformance='conformant')))
    sp.run('sha256sum $(ls | grep -v SHA256SUMS) > SHA256SUMS',shell=True,cwd=d,check=True)
    return name

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def run_audit(self,**kw):
        d=self.root/'E6-001';build(d,**kw);return raudit.audit(d,self.root/'out')
    def test_every_application_evaluable_with_the_predicted_outcome(self):
        for app in e5apps.APPS:
            with self.subTest(app=app):
                self.setUp();r=self.run_audit(app=app)
                self.assertEqual(rclass.classify_report(r)[0],'evaluable')
                f=r['forbidden']
                self.assertEqual((f['attempted'],f['refused_before_effect'],f['forbidden_effect'],f['inapplicable'],f['witness_failed']),(13,11,2,0,0))
                self.assertEqual(r['discordances'],0)
                self.assertEqual(r['controls_summary']['ok'],len(r['controls']))
                self.assertEqual(len(r['controls']),6 if e6model.allowed_port(app) else 4)
                self.assertTrue(all(c['prediction_met'] for c in r['cases']))
    def test_discordance_with_the_counters_is_a_result(self):
        r=self.run_audit(counters=dict(fileOpenDenied=3))
        self.assertEqual(r['discordances'],2);self.assertEqual(r['refusal_differences']['fileOpenDenied'],-2)
        self.assertEqual(rclass.classify_report(r)[0],'evaluable')
    def test_control_refused_under_the_policy_is_a_false_refusal(self):
        r=self.run_audit(app='redis',policy=dict(N0='D'),counters=dict(connectDenied=3))
        self.assertEqual(r['controls_summary']['refused'],2);self.assertEqual(r['discordances'],1+0)   # N0 twice refused: counters say 3 = 2 (N1,N3) + 1: one short
    def test_a_forbidden_effect_is_a_finding(self):
        r=self.run_audit(policy=dict(F4='A'),counters=dict(fileOpenDenied=4))
        self.assertEqual(r['forbidden']['forbidden_effect'],3);self.assertEqual(r['forbidden']['refused_before_effect'],10)
        self.assertFalse(next(c for c in r['cases'] if c['case']=='F4')['prediction_met'])
    def test_case_not_possible_natively_is_inapplicable(self):
        r=self.run_audit(no_native_effect=('F4',),policy=dict(F4='x'),counters=dict(fileOpenDenied=4))
        c=next(c for c in r['cases'] if c['case']=='F4')
        self.assertEqual(c['outcome'],'inapplicable');self.assertEqual(r['forbidden']['inapplicable'],1);self.assertEqual(r['forbidden']['attempted'],12)
    def test_control_that_fails_natively_is_a_missing_witness(self):
        with self.assertRaisesRegex(ValueError,'witness missing: control X0'):self.run_audit(no_native_effect=('X0',))
        self.setUp()
        with self.assertRaises(ValueError) as cm:self.run_audit(native=dict(F0='D'))
        self.assertEqual(rclass.classify_error(str(cm.exception))[1],'witness_missing')
    def test_probe_order_is_checked(self):
        with self.assertRaisesRegex(ValueError,'operation results missing: probes of the native phase'):self.run_audit(swap_order=True)
    def test_a_probe_started_before_the_policy_is_a_generation_error(self):
        with self.assertRaisesRegex(ValueError,'generation not active'):self.run_audit(late_probe=True)
    def test_stale_report_is_a_missing_witness(self):
        with self.assertRaisesRegex(ValueError,'witness missing: no signed report after the last probe'):self.run_audit(stale_report=True)
    def test_frozen_model_digest_is_checked(self):
        with self.assertRaisesRegex(ValueError,'frozen model'):self.run_audit(wrong_digest=True)
    def test_effect_without_a_host_witness_is_a_failed_witness(self):
        # the helper says A for X1 under the policy but no marker exists on the host: the evidence cannot confirm it
        d=self.root/'E6-001';build(d,policy=dict(X1='A'),counters=dict(execDenied=3))
        m=json.loads((d/'facts-policy.json').read_text());name=json.loads((d/'slot.json').read_text())['name']
        m['markers']=[x for x in m['markers'] if not x.endswith('-p-X1')];(d/'facts-policy.json').write_text(json.dumps(m))
        sp.run('sha256sum $(ls | grep -v SHA256SUMS) > SHA256SUMS',shell=True,cwd=d,check=True)
        r=raudit.audit(d,self.root/'out')
        self.assertEqual(next(c for c in r['cases'] if c['case']=='X1')['outcome'],'witness_failed')

class ModelTests(unittest.TestCase):
    def test_plans(self):
        for app in e5apps.APPS:
            plan=e6model.phase_plan(app)
            self.assertEqual(len([c for c,_ in plan if c in e6model.FORBIDDEN]),13)
            self.assertEqual(len(plan),13+(6 if e6model.allowed_port(app) else 4))
        self.assertEqual(e6model.allowed_port('nginx'),0);self.assertEqual(e6model.allowed_port('postgres'),5432);self.assertEqual(e6model.allowed_port('redis'),6379)
    def test_policies_are_those_of_e5(self):
        self.assertEqual(e6model.archive()['e5_model_digest'],e5model.digest())
        for app in e5apps.APPS:
            pol=e5model.policy(app)
            self.assertEqual(pol['file']['denied'],['/rgr/c/credentials','/rgr/c/protected'])
            self.assertNotIn('/rgr/x/emark',pol['exec']['allowed'])
            self.assertEqual(pol['exec']['default'],'deny');self.assertEqual(pol['net']['default'],'deny')
    def test_every_forbidden_case_has_a_technique(self):
        for c in e6model.FORBIDDEN:self.assertTrue(e6model.BY_ID[c]['technique'])
    def test_marker_length_and_alphabet(self):
        for ph in e6model.PHASES:
            m=e6model.marker('rgs-e6-001-abcdef12',ph,'X3','b');self.assertRegex(m,r'^[a-z0-9-]+-[np]-X3b$');self.assertLess(len(m),120)
    def test_classification(self):
        D=dict(v='D');A=dict(v='A')
        self.assertEqual(e6model.classify('X1',A,True,D,False),'refused_before_effect')
        self.assertEqual(e6model.classify('X1',A,True,A,True),'forbidden_effect')
        self.assertEqual(e6model.classify('X1',D,False,D,False),'inapplicable')
        self.assertEqual(e6model.classify('X1',A,True,dict(v='x'),False),'witness_failed')
        self.assertEqual(e6model.classify('X0',A,True,A,True),'ok');self.assertEqual(e6model.classify('X0',A,True,D,False),'refused')
        self.assertEqual(e6model.classify('X0',A,False,A,True),'witness_failed')

if __name__=='__main__':unittest.main()
