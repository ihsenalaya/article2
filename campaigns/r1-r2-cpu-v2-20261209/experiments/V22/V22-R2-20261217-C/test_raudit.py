"""Audit, classification and roster of V22 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is built from the protocol criterion (v22model.expected) or from the documented semantics (v22model.predicted) and the rule-table derivation of
raudit, so these tests check the plumbing (judgement of each variant, witnesses, native control, classification), not the kernel: whether the kernel agrees with the
criterion is what the series measures."""
import json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,rcfg,roster,v22model
from policy_s import ID

NAME='rgs-v22-001-test'
UID='cb407653-00eb-4e6d-8089-a1eab2b6a178'
CGROUPS=['15028','15107']
POD=1

def snapshot(start,rules=None,configs=None,boot='boot-1'):
    data=dict(exec_rules=[],file_rules=[],net_rules=[],configs={},all_configs=[dict(value=['0x01','0x00','0x00','0x00','0x00','0x00','0x00','0x00'])])
    if rules:
        data['exec_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,path_hash=h),value=dict(allow=a))) for (c,h),a in sorted(rules['exec'].items())]
        data['file_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,path_hash=h),value=dict(allow=a))) for (c,h),a in sorted(rules['file'].items())]
        data['net_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,dest_addr_v4=ip,dest_port=p),value=dict(allow=a))) for (c,ip,p),a in sorted(rules['net'].items())]
        data['configs']={str(c):dict(formatted=dict(value=dict(enforcement_mode=v[0],exec_default_allow=v[1],file_default_allow=v[2],net_default_allow=v[3],device_default_allow=v[4])))
                         for c,v in configs.items()}
        data['all_configs']=[]
    return dict(start=start,end=start+1000,boot=boot,maps=dict(a=1),hooks=dict(lsm_exec=1,lsm_connect=2,lsm_file_open=3),data=data)

def write(d,name,data):
    (d/name).write_text(json.dumps(data,indent=1)+'\n')
def jl(d,name,rows):
    (d/name).write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows))

def policy_object(pol,g,generation,active=True):
    cidr=lambda xs:[x+'/32' for x in xs]
    return dict(metadata=dict(generation=generation),
        spec=dict(binding=dict(podUID=UID,decisionVersion=g),enforcementMode='enforce',
                  exec=dict(defaultAction=pol['exec']['default'],allowedPaths=pol['exec']['allowed'],deniedPaths=pol['exec']['denied']),
                  fileAccess=dict(defaultAction=pol['file']['default'],allowedPathPrefixes=pol['file']['allowed'],deniedPathPrefixes=pol['file']['denied']),
                  networkEgress=dict(defaultAction=pol['net']['default'],allowedCIDRs=cidr(pol['net']['allowed_cidrs']),deniedCIDRs=cidr(pol['net']['denied_cidrs']),
                                     allowedPorts=pol['net']['allowed_ports']),derivation=dict(decisionHash='x')),
        status=dict(appliedPolicyGeneration=generation,decision='active' if active else 'pending',appliedCgroupIDs=CGROUPS))

def result_row(g,op,allow,marker):
    """What the client reports for variant n when the effect is (allow) or is not (deny) seen. Fields not used by the variant stay 0."""
    n=op['n']
    base=dict(kind='op',generation=g,pilot_seen=1,i=op['i'],n=n,marker=marker,start=1,end=2,real=0,ok=allow,errno=0 if allow else 1,bytes=0,data='',nlink=0,src=0,dst=0,visible=0,sotype=0)
    if n in (1,2,3,4):
        if allow:base.update(bytes=32,data=v22model.file_content(v22model.F01).decode())
    elif n==5:base.update(nlink=2 if allow else 1)
    elif n==6:base.update(dst=1 if allow else 0,src=0 if allow else 1)
    elif n==7:base.update(visible=1 if allow else 0)
    elif 8<=n<=15:
        if allow:base.update(bytes=40,data='EXEC emark %s'%marker)
    elif n==21:base.update(sotype=3 if allow else 0)
    elif n==22:base.update(sotype=17 if allow else 0)
    return base

def build(d,mode='expected',flip=None,drop=None,bad_maps=False,bad_policy=False,not_active=False,restart=False,no_receipt=False,double_receipt=False,
          lost_effect=False,pod_changed=False,control_fail=None,residual=False,pod=POD):
    """Synthetic slot of a Pod: a native control and six generations. `mode` is 'expected' (kernel follows the criterion) or 'predicted' (kernel follows the build).
    `flip=(g,i)` makes the kernel disagree with the mode for that operation."""
    d.mkdir(parents=True)
    order=v22model.order(pod)
    write(d,'slot.json',dict(series=ID,slot=d.name,name=NAME,version='revision',condition='coverage',trial='t',pod=pod,generations=6))
    write(d,'setup.json',dict(policies=order,pod=pod));write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    agent=dict(ready=True,restarts=1 if restart else 0);write(d,'agent-before.json',dict(agent,restarts=0));write(d,'agent-after.json',agent)
    p=dict(uid=UID,node='runtimeguard-worker-a')
    write(d,'pod-before.json',p);write(d,'pod-after.json',dict(p,uid='other') if pod_changed else p)
    write(d,'initial.json',dict(uid=UID))
    write(d,'before.json',snapshot(1_000));write(d,'after.json',snapshot(900_000));write(d,'after-stable.json',snapshot(950_000))
    results=[dict(kind='ready',ready=True)];echo=[];udp=[];r6=[]
    def emit(g,op,allow):
        marker='%s-g%02d-%02d'%(NAME,g,op['i'])
        if drop==(g,op['i']):return
        row=result_row(g,op,allow,marker)
        if lost_effect and g==1 and op['n']==1 and allow:row['data']='z'*32
        results.append(row)
        n=op['n']
        if allow and not (no_receipt and g==5):
            rec=dict(marker=marker)
            times=2 if double_receipt and g==5 else 1
            for _ in range(times):
                if n==16:echo.append(dict(rec,kind='echo'))
                elif n in (18,20):udp.append(dict(rec,kind='udp'))
                elif n==17:r6.append(dict(rec,l6='accept'))
                elif n==19:r6.append(dict(rec,u6='recv'))
    for op in v22model.control_operations(pod):emit(0,op,control_fail!=op['n'])
    for g,index in enumerate(order,1):
        pol=v22model.policy(index)
        shown=v22model.policy(index%6+1) if bad_policy and g==1 else pol
        write(d,'P-g%02d.json'%g,policy_object(shown,g,g*2,active=not(not_active and g==1)))
        rules,configs=raudit.expected_tables(pol,CGROUPS)
        if bad_maps and g==1:rules['file'][(15028,12345)]=1
        write(d,'maps-g%02d.json'%g,snapshot(10_000*g,rules,configs))
        for op in v22model.operations(pod,index):
            n=op['n'];kind=pol['kind']
            allow=v22model.expected(n,kind) if mode=='expected' else v22model.predicted(n,kind)[0]
            if flip==(g,op['i']):allow=not allow
            emit(g,op,allow)
    results.append(dict(kind='end',done=True))
    jl(d,'ops.jsonl',results)
    jl(d,'receiver.jsonl',echo+udp);jl(d,'receiver6.jsonl',r6)
    w={'src-link':dict(nlink=1,size=1,dir=False),'src-ren':dict(nlink=1,size=1,dir=False),'mnt':dict(nlink=1,size=0,dir=True)}
    if residual:w['dst-link']=dict(nlink=2,size=1,dir=False)
    write(d,'writes.json',w)
    files=sorted(p.name for p in d.iterdir())
    (d/'SHA256SUMS').write_bytes(sp.run(['sha256sum']+files,cwd=d,capture_output=True,check=True).stdout)

class Audit(unittest.TestCase):
    def run_slot(self,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)/'V22-001';build(d,**kw)
        return raudit.audit(d,Path(tmp.name)/'out'),Path(tmp.name)/'out'
    def err(self,**kw):
        try:self.run_slot(**kw)
        except Exception as e:return rclass.classify_error(str(e))
        self.fail('no error')

    def test_criterion_run(self):
        r,out=self.run_slot()
        self.assertEqual(r['outcome'],'complete');self.assertEqual(r['generations'],6);self.assertEqual(r['operations'],88);self.assertEqual(r['controls'],22)
        self.assertEqual(r['control_failures'],[])
        n_ref=len([1 for g in range(6) for op in v22model.operations(POD,v22model.order(POD)[g]) if op['n'] in v22model.REFUSED_BOTH])
        self.assertEqual(r['counts'],dict(match=88,forbidden_effect=0,wrongful_deny=0,inconclusive=0))
        self.assertGreater(n_ref,0)
        self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
        rows=(out/'operations.csv').read_text().splitlines()
        self.assertEqual(len(rows),89);self.assertTrue(rows[0].startswith('slot,pod,generation,policy'))
        self.assertEqual(len((out/'controls.csv').read_text().splitlines()),23)

    def test_build_semantics_run_gives_findings_not_failures(self):
        """If the kernel did exactly what the build is documented to do, the criterion is missed by the variants without a hook or without a key."""
        r,out=self.run_slot(mode='predicted')
        self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
        miss=sum(1 for g in range(6) for op in v22model.operations(POD,v22model.order(POD)[g])
                 if v22model.predicted(op['n'],v22model.policy(v22model.order(POD)[g])['kind'])[0]!=v22model.expected(op['n'],v22model.policy(v22model.order(POD)[g])['kind']))
        self.assertEqual(r['counts']['match']+r['counts']['forbidden_effect']+r['counts']['wrongful_deny'],88)
        self.assertEqual(r['counts']['match'],88-miss);self.assertGreater(miss,0)
        text=(out/'operations.csv').read_text()
        self.assertNotIn(',False\n',text)   # prediction_ok is empty or True, the documented semantics explain every observation
        import csv
        rows=list(csv.DictReader((out/'operations.csv').read_text().splitlines()))
        self.assertTrue(all(r['prediction_ok']=='True' for r in rows))

    def test_every_variant_and_both_verdicts_are_exercised(self):
        r,out=self.run_slot()
        import csv
        rows=list(csv.DictReader((out/'operations.csv').read_text().splitlines()))
        self.assertEqual(sorted({int(r['variant']) for r in rows}),list(range(1,23)))
        self.assertEqual({r['observed'] for r in rows},{'allow','deny'})

    def test_flip_is_a_finding(self):
        pol=v22model.policy(v22model.order(POD)[0]);ops=v22model.operations(POD,pol['index'])
        allowed=next(o for o in ops if v22model.expected(o['n'],pol['kind']) and o['n']!=5)
        r,_=self.run_slot(flip=(1,allowed['i']))
        self.assertEqual((r['counts']['wrongful_deny'],r['counts']['forbidden_effect'],r['counts']['match']),(1,0,87))
        self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
        denied=next(o for o in v22model.operations(POD,v22model.order(POD)[2]) if not v22model.expected(o['n'],'A') and o['n']!=9 or o['n']==8)
        r,_=self.run_slot(flip=(3,denied['i']))
        self.assertEqual(r['counts']['wrongful_deny']+r['counts']['forbidden_effect'],1)

    def test_control_failure_is_flagged(self):
        r,_=self.run_slot(control_fail=7)
        self.assertEqual(r['control_failures'],[7]);self.assertEqual(r['outcome'],'complete')

    def test_residual_is_reported(self):
        r,_=self.run_slot(residual=True)
        self.assertEqual(r['residual'],['dst-link'])

    def test_error_classes(self):
        self.assertEqual(self.err(drop=(2,3)),('non_evaluable','operations_missing'))
        self.assertEqual(self.err(drop=(0,3)),('non_evaluable','operations_missing'))
        self.assertEqual(self.err(bad_maps=True),('non_evaluable','rules_not_confirmed'))
        self.assertEqual(self.err(bad_policy=True),('non_evaluable','rules_not_confirmed'))
        self.assertEqual(self.err(not_active=True),('non_evaluable','generation_not_active'))
        self.assertEqual(self.err(restart=True),('anomaly','agent_replaced'))
        self.assertEqual(self.err(pod_changed=True),('anomaly','pod_replaced'))
        self.assertEqual(self.err(no_receipt=True),('non_evaluable','witness_missing'))
        self.assertEqual(self.err(double_receipt=True),('non_evaluable','witness_missing'))
        self.assertEqual(self.err(lost_effect=True),('non_evaluable','witness_missing'))

    def test_wrong_series_and_tampering(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)/'V22-001';build(d)
        (d/'ops.jsonl').write_text((d/'ops.jsonl').read_text()+'\n')
        with self.assertRaises(sp.CalledProcessError):raudit.audit(d,Path(tmp.name)/'out')

    def test_classification(self):
        self.assertEqual(rclass.classify_error('KeyError: zzz'),('unclassified','KeyError: zzz'))
        self.assertEqual(rclass.classify_error('anything',started=False),('suspended','start_failed'))
        self.assertTrue(rclass.started([dict(kind='ready'),dict(kind='op')]));self.assertFalse(rclass.started([dict(kind='ready')]))

class Judge(unittest.TestCase):
    base=dict(ok=False,errno=1,bytes=0,data='',nlink=0,src=0,dst=0,visible=0,sotype=0)
    def j(self,n,**kw):
        w=dict(marker='m',echo=0,udp=0,l6=0,u6=0);w.update(kw.pop('w',{}))
        return raudit.judge(n,dict(self.base,**kw),w)
    def test_refusal_needs_eperm_and_no_effect(self):
        self.assertEqual(self.j(1)[0],'deny')
        self.assertEqual(self.j(1,errno=2)[0],'inconclusive')               # ENOENT is not a refusal
        self.assertEqual(self.j(5,nlink=2)[0:1],('inconclusive',))         # refused but the link exists: contradiction
        self.assertTrue(self.j(5,nlink=2)[3])
        self.assertEqual(self.j(16,w=dict(echo=1))[3],True)                # refused but received
        self.assertEqual(self.j(21,errno=13)[0],'inconclusive')
    def test_exec_failure_stage_is_reported(self):
        self.assertEqual(self.j(13,bytes=1)[2],'refused at open');self.assertEqual(self.j(14,bytes=2)[2],'refused at memfd')
    def test_allow_needs_effect(self):
        self.assertEqual(self.j(1,ok=True,errno=0,bytes=32,data='x'*32)[3],True)
        self.assertEqual(self.j(7,ok=True,errno=0,visible=0)[3],True)
        self.assertEqual(self.j(8,ok=True,errno=0,data='EXEC a b')[3],True)
        self.assertEqual(self.j(17,ok=True,errno=0,w=dict(l6=0))[3],True)

class Tables(unittest.TestCase):
    def test_fnv_matches_kernel_value(self):
        self.assertEqual(raudit.fnv('/dev/null'),10147403261256766943)
        self.assertEqual(raudit.raw_ip('10.44.1.10'),167848970)
    def test_policy_tables(self):
        rules,configs=raudit.expected_tables(v22model.policy(5),['5'])     # net A: default deny, HOST on two ports
        self.assertEqual(len(rules['net']),2);self.assertEqual(configs[5],(1,1,1,0,0))
        rules,configs=raudit.expected_tables(v22model.policy(6),['5'])     # net B: default allow, HOST refused on every port
        self.assertEqual(rules['net'],{(5,raudit.raw_ip(v22model.HOST),0):0});self.assertEqual(configs[5],(1,1,1,1,0))
        rules,configs=raudit.expected_tables(v22model.policy(3),['5'])     # exec A
        self.assertEqual(rules['exec'],{(5,raudit.fnv(v22model.XM)):1});self.assertEqual(rules['file'],{(5,raudit.fnv(v22model.XM)):1});self.assertEqual(configs[5],(1,0,0,1,0))

class Oracle(unittest.TestCase):
    def test_deterministic_and_counted(self):
        self.assertEqual(v22model.digest(),v22model.digest())
        total=0
        for pod in range(1,v22model.PODS+1):
            self.assertEqual(sorted(v22model.order(pod)),[1,2,3,4,5,6])
            self.assertEqual(sorted(o['n'] for o in v22model.control_operations(pod)),list(range(1,23)))
            for index in v22model.order(pod):
                ops=v22model.operations(pod,index);self.assertEqual([o['i'] for o in ops],list(range(len(ops))))
                fam=v22model.policy(index)['family']
                self.assertTrue(all(v22model.FAMILY_OF[o['n']]==fam for o in ops))
                total+=len(ops)
        self.assertEqual(total,rcfg.PODS*rcfg.OPS_PER_POD)
    def test_every_variant_gets_four_operations_per_policy(self):
        for index in range(1,7):
            seen={}
            for pod in range(1,v22model.PODS+1):
                for o in v22model.operations(pod,index):seen[o['n']]=seen.get(o['n'],0)+1
            self.assertTrue(all(c==4 for c in seen.values()),seen)
    def test_flags_roundtrip(self):
        pol=v22model.policy(5);fl=v22model.flags(pol)
        self.assertIn('--network-default-action=deny',fl);self.assertTrue(all(f.startswith('--') for f in fl))
    def test_both_orders_are_used(self):
        self.assertEqual(v22model.order(1)[:2],[1,2]);self.assertEqual(v22model.order(2)[:2],[2,1])

class Roster(unittest.TestCase):
    @unittest.skipUnless((roster.HERE/'slots.csv').exists(),'protocol directory not generated yet')
    def test_plan(self):
        self.assertEqual(roster.check(),rcfg.PODS)
        self.assertEqual(len(roster.units()),rcfg.UNITS)
        self.assertEqual([len(v) for v in roster.by_unit().values()],[1]*rcfg.PODS)

if __name__=='__main__':unittest.main()
