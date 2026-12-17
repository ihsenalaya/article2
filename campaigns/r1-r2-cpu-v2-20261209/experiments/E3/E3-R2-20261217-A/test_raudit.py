"""Audit, classification and roster of E3 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is generated from a script of applied versions: the client sees the letter of the applied version 100 ms after its submission, the policy object is seen 20 ms
and applied 80 ms after it, the worker clock is 3 ms behind the pilot clock. These tests check the plumbing (integrity conditions, counts, delays, hybrids, witnesses,
classification), not the kernel: whether the kernel follows the signed decisions is what the series measures."""
import json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,rcfg,roster,e3model
from policy_s import ID

NAME='rgs-e3-001-test'
UID='cb407653-00eb-4e6d-8089-a1eab2b6a178'
CGROUPS=['15028','15107']
POD=11
OFFSET=3_000_000               # pilot clock - worker clock, ns
T0=1_800_000_000_000_000_000   # pilot real time of level 0, ns
M0=500_000_000_000             # pilot monotonic time of level 0, ns
MS=1_000_000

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

def policy_object(pol,version,active=True,uid=UID):
    cidr=lambda xs:[x+'/32' for x in xs]
    return dict(metadata=dict(generation=version),
        spec=dict(binding=dict(podUID=uid,decisionVersion=version),enforcementMode='enforce',
                  exec=dict(defaultAction=pol['exec']['default'],allowedPaths=pol['exec']['allowed'],deniedPaths=pol['exec']['denied']),
                  fileAccess=dict(defaultAction=pol['file']['default'],allowedPathPrefixes=pol['file']['allowed'],deniedPathPrefixes=pol['file']['denied']),
                  networkEgress=dict(defaultAction=pol['net']['default'],allowedCIDRs=cidr(pol['net']['allowed_cidrs']),deniedCIDRs=cidr(pol['net']['denied_cidrs']),
                                     allowedPorts=pol['net']['allowed_ports'])),
        status=dict(appliedPolicyGeneration=version,decision='active' if active else 'pending',appliedCgroupIDs=CGROUPS))

def build(d,skip=(),hybrid=False,receipt_for_refused=False,missing_receipt=False,bad_maps=False,control_fail=False,not_active=False,pod_changed=False,stale_maps_version=False):
    """Synthetic slot of the calibration Pod. `skip` is a set of versions that the agent never applies (superseded)."""
    d.mkdir(parents=True)
    levels=e3model.PILOT_LEVELS
    write(d,'slot.json',dict(series=ID,slot=d.name,name=NAME,version='revision',condition='poll-100',trial='t',pod=POD))
    write(d,'setup.json',dict(pod=POD,levels=[dict(rate=r,seconds=s) for r,s in levels]))
    write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    agent=dict(ready=True,restarts=0);write(d,'agent-before.json',agent);write(d,'agent-after.json',agent)
    p=dict(uid=UID,node='runtimeguard-worker-a')
    write(d,'pod-before.json',p);write(d,'pod-after.json',dict(p,uid='other') if pod_changed else p)
    write(d,'initial.json',dict(uid=UID))
    write(d,'before.json',snapshot(1_000));write(d,'after.json',snapshot(900_000));write(d,'after-stable.json',snapshot(950_000))
    A=e3model.policy('A')
    write(d,'P-start.json',policy_object(A,1,active=not not_active))
    rules,configs=raudit.expected_tables(A,CGROUPS);write(d,'maps-start.json',snapshot(5_000,rules,configs))
    ops=[dict(kind='ready',pilot_seen=1,ready=1)]
    ids=0;ranges={};times={};watch=[];upds=[];lv=[];verdicts=[]
    def run(prefix,t0,t1,pat):
        """A run of triples of 1.5 ms between pilot times t0 and t1 (pilot clock)."""
        nonlocal ids
        n=max(1,int((t1-t0)//(1500*1000)))
        w0=t0-OFFSET;w1=w0+n*1500*1000
        rec=dict(kind='run',pilot_seen=1,run=1,pat=pat,n=n,id0=ids+1,id1=ids+n,real0=w0,real0e=w0+1500*1000,real1s=w1-1500*1000,real1=w1,mono0=1,mono1=2,e=[0,0,0])
        ops.append(rec)
        if pat[2]=='A' or (pat[2]=='D' and receipt_for_refused and prefix!=NAME+'-c'):
            ranges.setdefault(prefix,[]).append([ids+1,ids+n])
            times[str(ids+1)]=w0+700*1000+OFFSET;times[str(ids+n)]=w1-700*1000+OFFSET
        ids+=n
    ops.append(dict(kind='level_start',pilot_seen=1,level_start=1,prefix=NAME+'-c',real=1,mono=1))
    first=ids+1
    run(NAME+'-c',T0-60*10**9,T0-57*10**9,'DAA' if control_fail else 'AAA')
    ops.append(dict(kind='level_done',pilot_seen=1,level_done=1,prefix=NAME+'-c',first=first,last=ids,real=1))
    watch.append(dict(mono=M0-10**9,utc=T0-10**9,type='MODIFIED',rv='1',gen=1,ver=1,applied=1,decision='active',verification='Verified',ready='True',observed=1))
    lv.append(dict(level=0,version=1,letter='A',generation=1,cgroups=CGROUPS,mono=M0-10**9,utc=T0-10**9))
    version=1;applied_version=1;now='A';hybrid_done=False;prev_maps=snapshot(5_000,rules,configs)
    pat={'A':'AAA','B':'DDD'}
    for n,(rate,seconds) in enumerate(levels,1):
        B=T0+n*100*10**9;BM=M0+n*100*10**9
        prefix='%s-%d'%(NAME,n)
        offs=e3model.schedule(rate,seconds)
        lv.append(dict(level=n,rate=rate,seconds=seconds,updates=len(offs),first_version=version+1,prefix=prefix,start_mono=BM,start_utc=B,lead=2.0,tail=5.0))
        events=[]
        for i,off in enumerate(offs):
            version+=1
            t=B+int((2.0+off)*10**9);tm=BM+int((2.0+off)*10**9)
            upds.append(dict(level=n,i=i,version=version,letter=e3model.letter(version),due_offset=off,late_ms=0.5,submit_utc=t,submit_mono=tm,resp_mono=tm+5*MS,http=200,token_sha256='x'))
            watch.append(dict(mono=tm+20*MS,utc=t+20*MS,type='MODIFIED',rv=str(version),gen=version,ver=version,applied=applied_version,decision='active',verification='Verified',ready='False',observed=version))
            if version not in skip:
                watch.append(dict(mono=tm+80*MS,utc=t+80*MS,type='MODIFIED',rv=str(version)+'b',gen=version,ver=version,applied=version,decision='active',verification='Verified',ready='True',observed=version))
                events.append((t+100*MS,version))
                applied_version=version
        end=B+int((2.0+seconds+4.0)*10**9)
        ops.append(dict(kind='level_start',pilot_seen=1,level_start=1,prefix=prefix,real=1,mono=1))
        first=ids+1
        cursor=B
        for t,v in events:
            l=e3model.letter(v)
            if l==now:continue
            run(prefix,cursor,t,pat[now])
            cursor=t
            if hybrid and not hybrid_done:
                hybrid_done=True
                run(prefix,cursor,cursor+1500*1000,'ADD')
                cursor+=1500*1000
            now=l
        run(prefix,cursor,end,pat[now])
        ops.append(dict(kind='level_done',pilot_seen=1,level_done=1,prefix=prefix,first=first,last=ids,real=1))
        lv.append(dict(level=n,end_mono=BM+int((2.0+seconds+4.0)*10**9),end_utc=end,last_version=version))
        pol=e3model.policy(e3model.letter(applied_version))
        rules,configs=raudit.expected_tables(pol,CGROUPS)
        if bad_maps and n==2:rules['file'][(15028,12345)]=1
        m=snapshot(10_000*n,rules,configs);write(d,'maps-L%d.json'%n,m)
        lv.append(dict(level=n,maps_mono=BM+int((2.0+seconds+10.0)*10**9),maps_generation=applied_version,maps_version=applied_version,applied=applied_version))
        verdicts.append(dict(label='live',generation=applied_version,seq=n,verdict=dict(valid=True,checks=[]),rc=0))
    ops.append(dict(kind='end',pilot_seen=1,done=1,ids=ids))
    jl(d,'ops.jsonl',ops);jl(d,'levels.jsonl',lv);jl(d,'updates.jsonl',upds);jl(d,'policy-watch.jsonl',watch);jl(d,'verdicts.jsonl',verdicts)
    if missing_receipt:ranges[NAME+'-1']=ranges[NAME+'-1'][1:]
    write(d,'receiver.json',dict(ranges=ranges,times=times))
    files=sorted(p.name for p in d.iterdir())
    (d/'SHA256SUMS').write_bytes(sp.run(['sha256sum']+files,cwd=d,capture_output=True,check=True).stdout)

def audited(**kw):
    tmp=tempfile.TemporaryDirectory()
    d=Path(tmp.name)/'E3-001'
    build(d,**kw)
    return tmp,d

class Audit(unittest.TestCase):
    def run_audit(self,**kw):
        tmp,d=audited(**kw);self.addCleanup(tmp.cleanup)
        return raudit.audit(d,Path(tmp.name)/'out')

    def test_clean_slot(self):
        r=self.run_audit()
        self.assertEqual(r['outcome'],'complete');self.assertEqual(rclass.classify_report(r),('evaluable','complete'))
        l1,l2,l3=r['levels']
        self.assertEqual((l1['submitted'],l2['submitted'],l3['submitted']),(2,10,100))
        for l in r['levels']:
            self.assertEqual((l['rejected'],l['versions_not_applied'],l['hybrid_runs']),(0,0,0))
            self.assertTrue(l['switches_match_applied'])
            self.assertIsNotNone(l['time_share_in_force_differs_from_latest_submission'])
            self.assertTrue(l['last_submitted_in_force'] and l['maps_equal_applied_policy'])
            self.assertEqual((l['switches_seen'],l['applied_letter_changes']),(l['submitted'],l['submitted']))
            self.assertAlmostEqual(l['submit_to_applied_status_ms']['median'],80.0,delta=0.5)
            self.assertAlmostEqual(l['submit_to_policy_ms']['median'],20.0,delta=0.5)
            self.assertAlmostEqual(l['submit_to_first_effect_ms']['median'],100.0,delta=3.0)   # the offset is bounded to a few ms
        self.assertLess(l1['time_share_in_force_differs_from_latest_submission'],0.05)       # 100 ms of lag in 10 s
        self.assertGreater(l3['time_share_in_force_differs_from_latest_submission'],0.5)     # lag as long as the interval: always behind
        self.assertTrue(r['clock_offset']['consistent']);self.assertAlmostEqual((r['clock_offset']['low_ms']+r['clock_offset']['high_ms'])/2,OFFSET/MS,delta=2.0)
        self.assertEqual(r['verifier']['reports'],3)

    def test_unapplied_versions_are_counted(self):
        r=self.run_audit(skip={5,6,7})
        l=r['levels'][1]
        self.assertEqual((l['accepted'],l['policy_versions_applied'],l['versions_not_applied']),(10,7,3))
        self.assertLess(l['applied_fraction'],1)

    def test_hybrid_is_a_finding_not_a_failure(self):
        r=self.run_audit(hybrid=True)
        self.assertEqual(rclass.classify_report(r)[0],'evaluable')
        l=r['levels'][0]
        self.assertEqual((l['hybrid_runs'],l['hybrid_triples'],l['hybrid_patterns']),(1,1,['ADD']))

    def test_witness_failures_make_the_slot_non_evaluable(self):
        for kw,why in ((dict(control_fail=True),'witness missing'),(dict(receipt_for_refused=True),'witness missing'),(dict(missing_receipt=True),'witness missing')):
            tmp,d=audited(**kw);self.addCleanup(tmp.cleanup)
            with self.assertRaisesRegex(ValueError,why) as c:raudit.audit(d,Path(tmp.name)/'out')
            self.assertEqual(rclass.classify_error(str(c.exception))[0],'non_evaluable')

    def test_kernel_tables_must_match_the_applied_policy(self):
        tmp,d=audited(bad_maps=True);self.addCleanup(tmp.cleanup)
        with self.assertRaisesRegex(ValueError,'rule tables differ from the policy') as c:raudit.audit(d,Path(tmp.name)/'out')
        self.assertEqual(rclass.classify_error(str(c.exception)),('non_evaluable','rules_not_confirmed'))

    def test_start_not_active_and_changed_pod(self):
        tmp,d=audited(not_active=True);self.addCleanup(tmp.cleanup)
        with self.assertRaisesRegex(ValueError,'generation not active'):raudit.audit(d,Path(tmp.name)/'out')
        tmp2,d2=audited(pod_changed=True);self.addCleanup(tmp2.cleanup)
        with self.assertRaisesRegex(ValueError,'pod changed') as c:raudit.audit(d2,Path(tmp2.name)/'out')
        self.assertEqual(rclass.classify_error(str(c.exception))[0],'anomaly')

    def test_tampering_is_detected(self):
        tmp,d=audited();self.addCleanup(tmp.cleanup)
        (d/'updates.jsonl').write_text((d/'updates.jsonl').read_text().replace('"http":200','"http":201',1))
        with self.assertRaises(sp.CalledProcessError):raudit.audit(d,Path(tmp.name)/'out')

class Plan(unittest.TestCase):
    def test_roster_and_classes(self):
        self.assertEqual(roster.check(),1)
        self.assertEqual(rclass.classify_error('x',started=False),('suspended','start_failed'))
        self.assertTrue(rclass.started([dict(kind='level_start',prefix=NAME+'-1')]));self.assertFalse(rclass.started([dict(kind='level_start',prefix=NAME+'-c')]))
        self.assertEqual(e3model.expected('A'),'AAA');self.assertEqual(e3model.expected('B'),'DDD')
        self.assertEqual(len(e3model.schedule(10.0,60)),600);self.assertEqual(len(e3model.schedule(0.1,120)),12)

if __name__=='__main__':unittest.main()
