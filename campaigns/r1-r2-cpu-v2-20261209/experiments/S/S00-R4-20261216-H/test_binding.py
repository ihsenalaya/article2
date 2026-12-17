import copy,json,re,sys,unittest,datetime
from pathlib import Path
import binding as b
root=Path(__file__).resolve().parent
old=root.parent/'S00-R1-20261216'/'calibration'
sys.path.insert(0,str(root.parents[2]/'experiments/T/T00-R1-20261216'))
from oracle import valid
def read(d,k):return json.loads((d/(k+'.json')).read_bytes())
def rows(d,k):return list(map(json.loads,(d/(k+'.jsonl')).read_bytes().splitlines()))
def replay(d):
    uid=read(d,'initial')['uid']
    c=next(x for x in read(d,'pod')['containerStatuses'] if x['name']=='probe')
    cid=c['containerID'].split('//')[1]
    trace=read(d,'trace-end')['trace']
    create,=[l for l in trace if 'cgroup_mkdir' in l and cid in l and uid.replace('-','_') in l]
    leaf=int(re.search(r' id=(\d+)',create)[1])
    logs=(d/'agent.log').read_text().splitlines()
    def event(tag,k):
        line=next(l for l in logs if tag in l and uid in l and f' leaf={leaf} ' in l)
        return int(re.search(k+r'=(\d+)',line)[1])
    def at(l):return int(re.search(r' (\d+[.]\d+): ',l)[1].replace('.',''))*1000
    m=read(d,'maps-active')
    p=read(d,'P-active')
    return dict(leaf=leaf,active=m['end'],configured=str(leaf) in m['data']['configs'] and str(leaf) in p['status']['appliedCgroupIDs'],
        provisional=event('startup provisional','confirmed_ns'),activation=event('startup reply','activation_ns'),
        execution=next(at(l) for l in trace if 'filename=/probe ' in l),
        connect=min(at(l) for l in trace if 'sys_connect(' in l and 'probe-' in l))
class Cases(unittest.TestCase):
    def setUp(self):
        d=old/'pilot-05'
        self.p=p=read(d,'P-active')
        self.t=t=read(d,'T-active')
        self.m=read(d,'maps-active')
        self.key=(d/'public.hex').read_text().strip()
        self.e=e=dict(uid=t['status']['podUID'],trial=read(d,'slot')['trial'],node=t['spec']['nodeName'],boot=self.m['boot'],image=p['spec']['binding']['imageDigest'],generation=t['status']['policyGeneration'],target=t['spec']['targetRef'],decision=t['status']['decisionHash'],policy=t['status']['policyHash'],decision_id=t['status']['decisionID'])
        self.app=dict(e,name='probe',container='a'*64,leaf=10542,pid=123,tids=[123],start_ticks=1,mono=1)
    def test_EINTR(self):
        self.assertEqual(sum(r['connect_errno']==4 for r in rows(old/'pilot-03','probe')),7)
    def test_premature(self):
        d=old/'pilot-04';r=replay(d)
        self.assertEqual(r['leaf'],9996)
        self.assertFalse(r['configured'])
        self.assertEqual([r[k] for k in ('active','provisional','activation','execution','connect')],[278830621402,278833599635,279520336511,279566531000,279567726000])
        self.assertGreater(read(d,'T-active')['status']['behavior']['connectAllowed'],0)
        self.assertEqual(read(d,'P-active')['status']['appliedCgroupIDs'],['9838'])
        self.assertEqual(read(d,'T-active')['status']['cgroupID'],'9838')
        self.assertEqual(read(d,'P-active')['metadata']['generation'],next(o['object']['metadata']['generation'] for o in rows(d,'policy') if '9996' in o.get('object',{}).get('status',{}).get('appliedCgroupIDs',[])))
    def test_good_10542(self):
        r=replay(old/'pilot-05')
        self.assertEqual(r['leaf'],10542)
        self.assertTrue(r['configured'])
        b.policy(self.p,self.e,10542)
        b.maps(self.m,self.p,10542,self.e['boot'])
    def test_launcher_only(self):
        obj=read(old/'pilot-04','fixture')
        obj['metadata']['uid']=self.e['uid']
        self.e['trial']=read(old/'pilot-04','slot')['trial']
        obj['status']={'initContainerStatuses':[{'name':'launcher','state':{'running':{}}}]}
        with self.assertRaisesRegex(ValueError,'probe_not_running'):b.identity(obj,self.e)
    def test_stale(self):
        for k,v in [('generation',1),('node','bad'),('uid','wrong'),('policy','bad'),('decision','bad')]:
            with self.assertRaises(ValueError):b.policy(self.p,{**self.e,k:v},10542)
    def test_wrong_leaf_same_generation(self):
        with self.assertRaisesRegex(ValueError,'leaf_absent'):b.policy(self.p,self.e,9996)
    def test_changes(self):
        for k in ('container','leaf','boot','uid','trial','pid','start_ticks'):
            with self.assertRaises(ValueError):b.continuity(self.app,{**self.app,k:'changed'},self.e,'a'*64)
    def test_bad_container(self):
        with self.assertRaises(ValueError):b.continuity(self.app,self.app,self.e,'z'*64)
    def test_aggregate(self):
        self.assertTrue(valid(self.t,self.key))
        self.t['status']['cgroupID']='10463'
        b.proof(self.t,self.p,self.e,True,0,0,2**62)
        self.assertFalse(valid(self.t,self.key))
    def test_invalid_signature(self):
        self.t['status']['signature']['signature']='00'*64
        with self.assertRaises(ValueError):b.proof(self.t,self.p,self.e,valid(self.t,self.key),0,0,2**62)
    def test_old(self):
        with self.assertRaises(ValueError):b.proof(self.t,self.p,self.e,True,0,2**61,2**62)
        with self.assertRaises(ValueError):b.proof(self.t,self.p,self.e,True,99,0,2**62)
    def test_maps(self):
        self.m['data']['configs']['10542']['value'][0]='0x00'
        with self.assertRaises(ValueError):b.maps(self.m,self.p,10542,self.e['boot'])
    def test_overlap_loss(self):
        calls=[dict(id=i,tid=i,start=1000,end=5000,port=32181) for i in [3,4]]
        entries=[dict(tid=i,ns=2000) for i in [4,3]]
        self.assertEqual(b.unique_pairs(calls,entries),{3:1,4:0})
        with self.assertRaises(ValueError):b.unique_pairs(calls,entries[:1])
    def test_no_exec(self):
        self.assertEqual(b.recipient(None,None,None,False,None,None),'unknown')
        self.assertEqual(b.recipient(3,4,(3,6),True,0,'allow'),'boundary')
        self.assertEqual(b.recipient(3,4,(5,6),True,0,None),'pre_effect')
        self.assertEqual(b.recipient(3,4,(5,6),False,110,None),'unknown')
if __name__=='__main__':unittest.main()
