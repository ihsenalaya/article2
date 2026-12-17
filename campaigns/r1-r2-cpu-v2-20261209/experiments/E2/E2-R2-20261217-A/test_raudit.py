"""Audit, classification and roster of E2 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is built from the independent oracle (e2model.decide) and the rule-table derivation of raudit, so these tests check the plumbing
(joins, witnesses, classification), not the kernel: whether the kernel agrees with the oracle is what the series measures."""
import json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,rcfg,roster,e2model
from policy_s import ID

NAME='rgs-e2-001-test'
UID='cb407653-00eb-4e6d-8089-a1eab2b6a178'
CGROUPS=['15028','15107']
POLICIES=[4,5]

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
    """What the client reports when the kernel agrees with the oracle."""
    base=dict(kind='op',generation=g,pilot_seen=1,i=op['i'],cls=op['cls'],target=op['target'],start=1,end=2)
    if op['cls']=='exec':
        return dict(base,ok=True,errno=0,bytes=40,data='EXEC %s %s_'%(op['target'],marker)) if allow else dict(base,ok=False,errno=1,bytes=0,data='')
    if op['cls']=='read':
        want=e2model.file_content(op['target']).decode()
        return dict(base,ok=True,errno=0,bytes=len(want),data=want) if allow else dict(base,ok=False,errno=1,bytes=0,data='')
    if op['cls']=='write':
        return dict(base,ok=allow,errno=0 if allow else 1,bytes=len(marker)+1 if allow else 0,data='')
    return dict(base,ok=allow,errno=0 if allow else 1,bytes=0,data='')

def build(d,flip=None,drop=None,bad_maps=False,bad_policy=False,not_active=False,restart=False,no_receipt=False,double_receipt=False,
          lost_write=False,wrong_bytes=False,policies=POLICIES,pod_changed=False):
    """Synthetic slot of len(policies) generations. `flip=(g,i)` makes the kernel disagree with the oracle for that operation."""
    d.mkdir(parents=True)
    write(d,'slot.json',dict(series=ID,slot=d.name,name=NAME,version='revision',condition='watch-10000',trial='t',first_policy=policies[0],count=len(policies)))
    write(d,'setup.json',dict(policies=policies));write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    agent=dict(ready=True,restarts=1 if restart else 0);write(d,'agent-before.json',dict(agent,restarts=0));write(d,'agent-after.json',agent)
    pod=dict(uid=UID,node='runtimeguard-worker-a')
    write(d,'pod-before.json',pod);write(d,'pod-after.json',dict(pod,uid='other') if pod_changed else pod)
    write(d,'initial.json',dict(uid=UID))
    write(d,'before.json',snapshot(1_000));write(d,'after.json',snapshot(900_000));write(d,'after-stable.json',snapshot(950_000))
    results=[dict(kind='ready',ready=True)];receipts=[];writes={}
    for g,index in enumerate(policies,1):
        pol=e2model.policy(index)
        shown=e2model.policy(index+7) if bad_policy and g==1 else pol
        write(d,'P-g%02d.json'%g,policy_object(shown,g,g*2,active=not(not_active and g==1)))
        rules,configs=raudit.expected_tables(pol,CGROUPS)
        if bad_maps and g==1:
            rules['file'][(15028,12345)]=1
        write(d,'maps-g%02d.json'%g,snapshot(10_000*g,rules,configs))
        for op in e2model.operations(index,pol):
            allow,_=e2model.decide(pol,op)
            if flip==(g,op['i']):allow=not allow
            marker='%s-g%02d-%02d'%(NAME,g,op['i'])
            if drop==(g,op['i']):continue
            row=result_row(g,op,allow,marker)
            if wrong_bytes and op['cls']=='read' and allow and g==1:row['data']='z'*len(row['data'])
            results.append(row)
            if op['cls']=='connect' and allow and not (no_receipt and g==1):
                receipts.append(dict(marker=marker,port=op['port'],host=op['host']))
                if double_receipt and g==1:receipts.append(dict(marker=marker,port=op['port'],host=op['host']))
            if op['cls']=='write' and allow and not (lost_write and g==1):writes.setdefault(op['target'].rsplit('/',1)[1],[]).append(marker)
    results.append(dict(kind='end',done=True))
    jl(d,'ops.jsonl',results)
    jl(d,'receiver.jsonl',[r for r in receipts if r['host']==e2model.HOSTS[0]])
    jl(d,'receiver-worker.jsonl',[r for r in receipts if r['host']==e2model.HOSTS[1]])
    write(d,'writes.json',{k:'\n'.join(v)+'\n' for k,v in writes.items()})
    files=sorted(p.name for p in d.iterdir())
    (d/'SHA256SUMS').write_bytes(sp.run(['sha256sum']+files,cwd=d,capture_output=True,check=True).stdout)

class Audit(unittest.TestCase):
    def run_slot(self,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)/'E2-001';build(d,**kw)
        return raudit.audit(d,Path(tmp.name)/'out'),Path(tmp.name)/'out'
    def err(self,**kw):
        try:self.run_slot(**kw)
        except Exception as e:return rclass.classify_error(str(e))
        self.fail('no error')

    def test_agreement(self):
        r,out=self.run_slot()
        self.assertEqual(r['outcome'],'complete');self.assertEqual(r['generations'],2);self.assertEqual(r['operations'],100)
        self.assertEqual(r['counts'],dict(match=100,undue_allow=0,wrongful_deny=0,inconclusive=0))
        self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
        rows=(out/'operations.csv').read_text().splitlines()
        self.assertEqual(len(rows),101);self.assertTrue(rows[0].startswith('generation,policy,i,cls'))

    def test_every_class_and_both_verdicts_are_exercised(self):
        r,out=self.run_slot()
        text=(out/'operations.csv').read_text()
        for cls in e2model.CLASSES:self.assertIn(','+cls+',',text)
        self.assertIn(',allow,',text);self.assertIn(',deny,',text)

    def test_divergence_is_a_finding_not_a_failure(self):
        pol=e2model.policy(4);ops=e2model.operations(4,pol)
        allowed=next(o for o in ops if e2model.decide(pol,o)[0]);denied=next(o for o in ops if not e2model.decide(pol,o)[0])
        r,_=self.run_slot(flip=(1,allowed['i']))
        self.assertEqual((r['counts']['wrongful_deny'],r['counts']['undue_allow'],r['counts']['match']),(1,0,99))
        self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
        r,_=self.run_slot(flip=(1,denied['i']))
        self.assertEqual((r['counts']['wrongful_deny'],r['counts']['undue_allow']),(0,1))

    def test_error_classes(self):
        self.assertEqual(self.err(drop=(2,3)),('non_evaluable','operations_missing'))
        self.assertEqual(self.err(bad_maps=True),('non_evaluable','rules_not_confirmed'))
        self.assertEqual(self.err(bad_policy=True),('non_evaluable','rules_not_confirmed'))
        self.assertEqual(self.err(not_active=True),('non_evaluable','generation_not_active'))
        self.assertEqual(self.err(restart=True),('anomaly','agent_replaced'))
        self.assertEqual(self.err(pod_changed=True),('anomaly','pod_replaced'))
        self.assertEqual(self.err(no_receipt=True),('non_evaluable','witness_missing'))
        self.assertEqual(self.err(double_receipt=True),('non_evaluable','witness_missing'))
        self.assertEqual(self.err(lost_write=True),('non_evaluable','witness_missing'))
        self.assertEqual(self.err(wrong_bytes=True),('non_evaluable','witness_missing'))

    def test_wrong_series_and_tampering(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)/'E2-001';build(d)
        (d/'ops.jsonl').write_text((d/'ops.jsonl').read_text()+'\n')
        with self.assertRaises(sp.CalledProcessError):raudit.audit(d,Path(tmp.name)/'out')

    def test_classification(self):
        self.assertEqual(rclass.classify_error('KeyError: zzz'),('unclassified','KeyError: zzz'))
        self.assertEqual(rclass.classify_error('anything',started=False),('suspended','start_failed'))
        self.assertTrue(rclass.started([dict(kind='ready'),dict(kind='op')]));self.assertFalse(rclass.started([dict(kind='ready')]))
        t=rclass.tally([dict(**{'class':'evaluable'},reason='complete')]*4+[dict(**{'class':'non_evaluable'},reason='witness_missing')])
        self.assertEqual((t['planned'],t['evaluable'],t['realized'],t['reasons']),(5,4,5,dict(witness_missing=1)))
        self.assertEqual(rclass.block_verdict(rclass.tally([dict(**{'class':'evaluable'},reason='c')]*5)),'usable')
        self.assertEqual(rclass.block_verdict(rclass.tally([dict(**{'class':'evaluable'},reason='c')]*3+[dict(**{'class':'non_evaluable'},reason='r')]*2)),'inconclusive')
        self.assertEqual(rclass.block_verdict(rclass.tally([dict(**{'class':'anomaly'},reason='r')])),'held')

class Tables(unittest.TestCase):
    def test_fnv_matches_kernel_value(self):
        # hash of "/dev/null" taken from a real kernel map of the R series
        self.assertEqual(raudit.fnv('/dev/null'),10147403261256766943)
        self.assertEqual(raudit.raw_ip('10.44.1.10'),167848970)

    def test_deny_wins_on_the_same_key_and_net_cross_product(self):
        pol=dict(exec=dict(default='allow',allowed=['/rgr/x/e01'],denied=['/rgr/x/e01']),file=dict(default='deny',allowed=[],denied=[]),
                 net=dict(default='deny',allowed_cidrs=['10.44.1.30','10.44.1.20'],allowed_ports=[32201,32202],denied_cidrs=['10.44.1.20']))
        rules,configs=raudit.expected_tables(pol,['5'])
        self.assertEqual(rules['exec'],{(5,raudit.fnv('/rgr/x/e01')):0})
        self.assertEqual(len(rules['net']),5)           # 2 hosts x 2 ports + the wildcard deny of one host
        self.assertEqual(rules['net'][(5,raudit.raw_ip('10.44.1.20'),0)],0)
        self.assertEqual(configs[5],(1,1,0,0,0))

class Oracle(unittest.TestCase):
    def test_deterministic_and_balanced(self):
        self.assertEqual(e2model.digest(),e2model.digest())
        allow=deny=0;by={}
        for i in range(1,rcfg.POLICIES+1):
            pol=e2model.policy(i);ops=e2model.operations(i,pol)
            self.assertEqual(len(ops),rcfg.OPS);self.assertEqual([o['i'] for o in ops],list(range(rcfg.OPS)))
            self.assertEqual({c:sum(1 for o in ops if o['cls']==c) for c in e2model.CLASSES},dict(exec=14,read=14,write=8,connect=14))
            for o in ops:
                a,rule=e2model.decide(pol,o);allow+=a;deny+=not a;by[rule]=by.get(rule,0)+1
        total=allow+deny
        self.assertTrue(0.35<allow/total<0.65,allow/total)
        self.assertTrue(all(by[k]>total*0.05 for k in ('allow-entry','deny-entry','default')),by)

    def test_flags_roundtrip(self):
        pol=e2model.policy(3);fl=e2model.flags(pol)
        self.assertIn('--exec-default-action='+pol['exec']['default'],fl)
        self.assertTrue(all(f.startswith('--') for f in fl))

class Roster(unittest.TestCase):
    @unittest.skipUnless((roster.HERE/'slots.csv').exists(),'protocol directory not generated yet')
    def test_plan(self):
        self.assertEqual(roster.check(),20)
        self.assertEqual(len(roster.units()),rcfg.UNITS)
        self.assertEqual([len(v) for v in roster.by_unit().values()],[5,5,5,5])
        self.assertEqual(len(roster.generate()),20)

if __name__=='__main__':unittest.main()
