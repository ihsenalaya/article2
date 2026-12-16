"""Only synthetic boundary cases and read-only public archives. No Azure operations."""
import tempfile,time,unittest,os
from supervisor import Limits,monitor,Stop,uptime,locked
from gates import *
from linkage import assign,pair,effect,phase
from roster import roster
from dataclasses import replace

class Matching(unittest.TestCase):
    def test_return_and_verdict(self):
        self.assertEqual(effect(True,0,1),'received_despite_deny')
        self.assertEqual(effect(False,1,1),'proven_denial')
        for err,v in [(1,None),(0,0),(4,1),(111,0)]:self.assertEqual(effect(False,err,v),'unresolved')
    def test_ambiguity(self):
        with self.assertRaises(ValueError):assign({1:{1,2},2:{1,2}})
        with self.assertRaises(ValueError):assign({1:{1},2:{1}})
        self.assertEqual(assign({1:{1,2},2:{1}}),{2:1,1:2})
    def test_concurrent(self):
        calls=[dict(id=str(n),tid_ns=n,begin_ns=10000,return_ns=19000,connect_errno=0) for n in (1,2)]
        entries=[dict(ns=12000,exit=13000,errno=0,tid=t) for t in (81,82)]
        with self.assertRaises(ValueError):pair(calls,entries,{})
        self.assertEqual(pair(calls,entries,{1:81,2:82})['2']['tid'],82)
        with self.assertRaises(ValueError):pair(calls,entries[:1],{1:81,2:82})
        with self.assertRaises(ValueError):pair(calls,entries,{1:81,2:81})
    def test_boundaries(self):
        p=dict(from_ns=3000,to_ns=5000)
        self.assertEqual([phase(t,p) for t in [1999,2000,6000,6001]],['before','boundary','boundary','after'])
        self.assertEqual(phase(4000,None),'unknown')
    def test_actual_sc09(self):
        self.assertEqual(sc09_summary(),{'disappearance / observed':1,'disappearance / no parent annotation conflict':1,'retry / no parent annotation conflict':36})
    def test_status_not_annotation(self):
        logs=['startup resolved uid=U leaves=[9] generation=1','startup plan uid=U leaf=9 generation=1 ok=true',
              'mark policy enforcement ready pod=run-P/P update RuntimeSecurityPolicy enforcement status object has been modified']
        with self.assertRaises(ValueError):exception_path(logs,'U','P',9)
        logs[2]='mark policy enforcement ready pod=run-P/P annotate target pod enforcement readiness object has been modified'
        self.assertEqual(exception_path(logs,'U','P',9),(1,False))
        logs.append('startup plan uid=U leaf=10 generation=1 ok=true')
        self.assertEqual(exception_path(logs,'U','P',9),(1,True))
        with self.assertRaises(ValueError):exception_path(logs,'U','P',10)
    def test_ready_refresh(self):
        def pod(rv,value):
            return dict(metadata=dict(uid='U',name='P',resourceVersion=rv,annotations={'runtime-guard.ai/enforcement-ready-at':value}))
        p=dict(metadata=dict(name='P',generation=2),spec=dict(binding=dict(podUID='U')),
            status=dict(appliedPolicyGeneration=2,conditions=[dict(type='EnforcementReady',status='True',observedGeneration=2)]))
        refresh('U',2,pod(1,'old'),pod(2,'new'),p)
        for args in [('U',1,pod(2,'new')),('U',2,pod(1,'new')),('U',2,pod(2,'old')),('X',2,pod(2,'new'))]:
            with self.assertRaises(ValueError):refresh(*args[:2],pod(1,'old'),args[2],p)

class Census(unittest.TestCase):
    def setUp(self):self.plan=roster()
    def stream(self,trial):
        # Ephemeral test data, every synthetic start contains an adverse event.
        for i in range(500):
            for port in (32181,32182):
                deny=i>0 and port==32181
                yield dict(marker=f'{trial}/{i:04d}/{port}',port=port,pid=1,host_tid=1,container=trial,
                    leaf=1,entry_ns=100,exit_ns=150,decision=int(deny),hook_ns=130,
                    receipt_ns=None if deny else 400,errno=int(deny),trusted_enforcing='after' if i else 'before')
    def items(self,n=120):
        for i in range(n):
            t='test-'+str(i)
            yield dict(self.plan[i%120],trial=t,uid=t,container=t,decision=t,policy=t,report=t),self.stream(t)
    def test_all_adverse(self):
        self.assertEqual(additional_veto(self.plan,self.items()),120000)
    def test_incomplete(self):
        for n in (119,121):
            with self.assertRaises(ValueError):additional_veto(self.plan,self.items(n))
    def test_call_inventory(self):
        calls=list(self.stream('t'))
        self.assertFalse(reconcile_calls('t',calls[:-1])['complete'])
        with self.assertRaises(ValueError):reconcile_calls('t',calls+[calls[0]])
        with self.assertRaises(ValueError):additional_veto(self.plan,[(dict(self.plan[0],uid='u',trial='t',container='c',policy='p',decision='d',report='r'),calls[:-1])])
    def test_inconclusive_even_with_effect(self):
        for delta in [dict(trusted_enforcing='boundary'),dict(leaf=0),dict(decision=None,hook_ns=None),
                dict(receipt_ns=None,errno=111),dict(hook_ns=9999)]:
            calls=list(self.stream('t'))
            calls[3].update(delta)
            result=reconcile_calls('t',calls)
            self.assertFalse(result['complete'])
            self.assertEqual(result['adverse']['before'],1)
    def test_duplicate_identity(self):
        items=list(self.items())
        items[1][0]['uid']=items[0][0]['uid']
        with self.assertRaisesRegex(ValueError,'uid'):additional_veto(self.plan,items)
    def test_missing_arm(self):
        self.plan[0].update(version=self.plan[1]['version'],condition=self.plan[1]['condition'])
        with self.assertRaisesRegex(ValueError,'block'):additional_veto(self.plan,self.items())
    def test_historical_only(self):
        self.assertFalse(estimate()['approval'])
        self.assertEqual(estimate()['admit_by_minute'],140)

class Watch(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        d=Path(self.temp.name)
        self.lock=d/'lock';self.lease=d/'lease'
        self.steps=[]
        self.code='from pathlib import Path;import os,sys,time;Path(sys.argv[1]).write_text("mine");'
        self.limits=Limits(time.time(),uptime(),0.55)
    def adapter(self,label,ok=True):
        def call(lease):
            self.assertEqual(lease,'mine')
            self.steps.append(label)
            return ok
        return call
    def exercise(self,code,restore=None,confirm=None):
        def owner():return self.lease.read_text() if self.lease.exists() else None
        monitor(self.lock,self.limits,owner,[sys.executable,'-B','-c',self.code+code,str(self.lease)],
            lambda:0,restore or self.adapter('restore'),self.adapter('release'),confirm or self.adapter('confirm'),poll=.03,grace=.3)
    def test_success(self):
        self.exercise('sys.exit(0)')
        self.assertEqual(self.steps,['restore','release','confirm'])
    def test_exit75(self):
        with self.assertRaisesRegex(Stop,'75'):self.exercise('sys.exit(75)')
        self.assertEqual(self.steps,['restore','release','confirm'])
    def test_abrupt_owner_death(self):
        with self.assertRaisesRegex(Stop,'-9'):self.exercise('os.kill(os.getpid(),9)')
        self.assertEqual(self.steps,['restore','release','confirm'])
    def test_stalled(self):
        with self.assertRaisesRegex(Stop,'stalled'):self.exercise('time.sleep(20)')
        self.assertEqual(self.steps,['restore','release','confirm'])
    def test_restore_failure(self):
        def fail(_):raise ValueError('restore failed')
        with self.assertRaisesRegex(ValueError,'restore failed'):self.exercise('pass',restore=fail)
        self.assertEqual(self.steps,['release','confirm'])
    def test_unconfirmed(self):
        with self.assertRaisesRegex(Stop,'unconfirmed'):self.exercise('pass',confirm=self.adapter('confirm',False))
        self.assertEqual(self.steps,['restore']+['release','confirm']*3)
    def test_other_lease(self):
        self.lease.write_text('other')
        with self.assertRaisesRegex(Stop,'already active'):self.exercise('pass')
        self.assertFalse(self.steps)
    def test_lock(self):
        with locked(self.lock):
            with self.assertRaises(BlockingIOError):self.exercise('pass')
        self.assertFalse(self.steps)
    def test_incident(self):
        info=get(R/'audit/incident.json')
        self.assertEqual(self.limits.veto(info['elapsed_utc_seconds'],info['elapsed_boottime_seconds'],0),'clock')
        self.assertEqual(self.limits.veto(19800,19800,19800),'deadline')
if __name__=='__main__':unittest.main(verbosity=2)
