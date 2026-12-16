import os,sys,time,tempfile,copy,unittest,subprocess
from qualification import *
from lifecycle import guarded,incident
from reservation import ticket,ROLES
from supervisor import Stop
import independent as auditor
from unittest.mock import patch
from test_clock import sample,synthetic_lease
from policy_s import disposition
from forensic import topology

class Sim:
    def __init__(self,tmp):
        self.token='test-reservation-1'
        self.origin=time.time_ns()
        self.start=time.monotonic_ns()
        self.lease=dict(synthetic_lease({r:'uid-'+r for r in ROLES},self.origin),reservation_id=self.token)
        self.file=Path(tmp)/'owner'
        self.events=[]
        self.states={k:'PowerState/running' for k in ROLES}
        self.fail=False;self.unconfirmed=False;self.scope=dict(self.lease['identities'])
    def acquisition_sequence(self):return 0
    def boot(self):return self.lease['boot']
    def owner(self):return self.file.read_text() if self.file.exists() else None
    def reserved(self,token):return self.scope
    def identity(self,role):return 'uid-'+role
    def staged(self,token):return True
    def restore(self,token,timeout):
        self.events.append('restore')
        return dict(initial='a',current='a',agent_restored=True,manager_restored=True,service_active=True,
            runtimeclass=False,maps=get(R/'controls/sc02/before.json'))
    def deallocate(self,token,role,identity,timeout):
        self.events.append(role)
        if self.fail:
            self.fail=False
            raise TimeoutError
        self.states[role]='PowerState/deallocated'
    def instance_view(self,role):
        return 'PowerState/deallocating' if self.unconfirmed else self.states[role]
    def save_views(self,token,views):self.events.append('confirmed' if all(v=='PowerState/deallocated' for v in views.values()) else 'pending')

class Supervision(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.s=Sim(self.tmp.name)
    def call(self,op,phase='qualify'):
        code='import os,sys,pathlib,signal;pathlib.Path(sys.argv[1]).write_text(sys.argv[2]);pathlib.Path(sys.argv[1]+".phase").write_text(sys.argv[3]);'+op
        with patch('clock_source.read_sample',side_effect=lambda:sample(self.s.origin,((time.monotonic_ns()-self.s.start)//250000000)*250000000)):
            guarded(self.s.lease,self.s,[sys.executable,'-B','-c',code,str(self.s.file),self.s.token,phase],Path(self.tmp.name)/'lock',.02,.1)
    def test_temporary_failure(self):
        self.s.fail=True
        self.call('pass')
        self.assertEqual(self.s.events.count('restore'),1)
        self.assertEqual(self.s.events[-1],'confirmed')
    def test_other_machine(self):
        self.s.scope['runtimeguard-worker-b']='other'
        with self.assertRaisesRegex(Stop,'release unconfirmed') as caught:self.call('pass')
        self.assertIsInstance(caught.exception.__cause__,ValueError)
        self.assertEqual(str(caught.exception.__cause__),'outside scope')
        self.assertFalse(self.s.events)
    def test_wrong_owner(self):
        self.s.lease['reservation_id']='another-reservation'
        with self.assertRaisesRegex(Stop,'release unconfirmed') as caught:self.call('pass')
        self.assertIsInstance(caught.exception.__cause__,ValueError)
        self.assertEqual(str(caught.exception.__cause__),'foreign reservation')
        self.assertFalse(self.s.events)
    def test_exit_and_phase(self):
        for ph,op in [('qualification','sys.exit(75)'),('before-freeze','os.kill(os.getpid(),9)'),('formal','os.kill(os.getpid(),signal.SIGINT)'),('closure','raise RuntimeError("controlled exception")')]:
            with self.subTest(phase=ph),tempfile.TemporaryDirectory() as tmp:
                self.s=Sim(tmp)
                with self.assertRaises(Stop):self.call(op,ph)
                self.assertEqual(self.s.events,['restore',*ROLES,'confirmed'])
                self.assertEqual(Path(str(self.s.file)+'.phase').read_text(),ph)
    def test_no_instance_confirmation(self):
        self.s.unconfirmed=True
        with self.assertRaisesRegex(Stop,'unconfirmed'):self.call('pass')
        self.assertEqual(self.s.events.count('pending'),3)
    def test_session_clock(self):
        a=incident()
        self.assertEqual((a['exit_code'],a['clock_result'],a['clock_delta_seconds'],a['no_progress_result'],a['git_rechecks']),(75,'clock',10.758,'stalled',4))
        self.assertLess(abs(a['idle_minutes']-142),1)

def route():
    fields=[('parent_write',dict(leaf=5,generation=2,from_ns=1,to_ns=2,ok=True,agent_principal='A')),
        ('annotation_conflict',dict(leaf=5,generation=2,actor='A',prior_ready='old',code=409,resource='pods',audit_id='c')),
        ('post_conflict_read',dict(rv=4,ready='old')),
        ('retry_plan',dict(leaf=9,generation=2,from_ns=3,to_ns=4,ok=True)),
        ('annotation_update',dict(actor='A',audit_id='a',code=200,resource='pods',request_rv=4,rv=5,ready='new')),
        ('pod_read',dict(rv=6,ready='new')),
        ('policy_read',dict(generation=2,observed=2,applied=2,ready=True)),
        ('retired',dict(absent=True,continuous_observation=True))]
    return [dict(kind=kind,seq=i,observer_ns=i+1,uid='U',**extra) for i,(kind,extra) in enumerate(fields)]
class Cleanup(unittest.TestCase):
    def test_retry(self):
        self.assertEqual(trajectory(route(),'U',5,True),2)
        r=route()
        self.assertEqual(trajectory(r[:3]+[dict(r[-1],seq=3)],'U',5,False),2)
    def test_false_positives(self):
        for idx,delta in [(0,dict(leaf=7)),(0,dict(leaf=9)),(1,dict(resource='policies')),(3,dict(uid='other')),
            (1,dict(prior_ready='new')),(2,dict(ready='new')),(3,dict(from_ns=1)),(4,dict(actor='other')),
            (4,dict(code=409)),(5,dict(rv=3)),(6,dict(observed=1)),(7,dict(continuous_observation=False))]:
            r=route();r[idx].update(delta)
            with self.subTest(delta=delta),self.assertRaises(ValueError):trajectory(r,'U',5,True)
    def test_late_read(self):
        d=R/'challenges/disappearance'
        aa=[get(d/'agent-before.json')]*4
        seq=[get(d/(k+'.json')) for k in ['before','after','after-stable']]
        last=seq[1]['end']+169_000_000_000
        seq.append(dict(seq[-1],start=last,end=last+1))
        retirement(seq,aa)
        for delta in [dict(start=last-1),dict(boot='another'),dict(maps={}),dict(data=dict(seq[-1]['data'],all_configs=[dict(value=['0']*8)]))]:
            with self.assertRaises(ValueError):retirement(seq[:3]+[dict(seq[-1],**delta)],aa)
        with self.assertRaises(ValueError):retirement(seq,aa[:3]+[dict(aa[-1],restarts=1)])
        with self.assertRaises(ValueError):retirement(seq,aa[:3]+[dict(aa[-1],uid='replacement')])
    def test_id_reuse(self):
        initial={7:'live',9:'new-owner'}
        unchanged_live(initial,dict(initial),[5,9],[7,9])
        for x in [{9:'new-owner'},{7:'live'},{**initial,5:'old'}]:
            with self.assertRaises(ValueError):unchanged_live(initial,x,[5,9],[7,9])
    def test_fixture(self):
        pod,rbac=dedicated('retry',get(R/'images.json'))
        self.assertIn('--hold=0s',pod['spec']['initContainers'][0]['args'])
        self.assertEqual(len(rbac),2)
        self.assertEqual(set(topology(Q/'records/S-003')[0]),{'parent','sandbox','launcher','probe'})
        self.assertEqual(set(topology(R/'challenges/disappearance')[0]),{'parent','sandbox','probe'})
        for k,(n,s) in SPEC.items():
            with self.assertRaises(ValueError):scheduled(k,0,0,n)
            with self.assertRaises(ValueError):scheduled(k,0,s-200,0)
class Independent(unittest.TestCase):
    def test_ledger(self):
        slots=auditor.plan()
        events=[]
        for s in slots:
            for status in ('reserved','sealed','verified'):
                events.append(dict(s,event=status,series=auditor.HERE.name,trial='test'+s['slot'],name='mock',reference='mock',utc='2026-01-01T00:00:00+00:00'))
        auditor.ledger(slots,events)
        for delta in [dict(series='Q2'),dict(slot='SR4-002'),dict(event='hold'),dict(version='other'),dict(trial=events[3]['trial'])]:
            with self.assertRaises(ValueError):auditor.ledger(slots,[dict(events[0],**delta)]+events[1:])
        with self.assertRaises(ValueError):auditor.ledger(slots,events[:-3])
    def test_tq1(self):
        auditor.interval(1,50000001)
        with self.assertRaises(ValueError):auditor.interval(1,50000002)
        with self.assertRaises(ValueError):auditor.window(5,0,2000001)
        self.assertEqual(auditor.window(2000,3000,4000),'boundary')
    def test_adverse(self):
        d=Q/'records/S-001'
        a=Q/'analysis/S-001'
        t=get(d/'slot.json')['trial']
        stream=auditor.table(a/'calls.csv')
        probe=rows(d/'probe.jsonl')
        w=[x for x in rows(d/'receiver.jsonl') if '/' in x['marker']]
        stages={x['stage']:int(x['worker_ns']) for x in auditor.table(a/'timeline.csv')}
        args=[stages['activate_lo'],stages['activate_hi']]
        self.assertGreater(auditor.calls(t,stream,probe,w,*args)['pre'],0)
        for subset in [[],w[:-1],w+w[:1]]:
            with self.assertRaises(ValueError):auditor.calls(t,stream,probe,subset,*args)
        with self.assertRaises(ValueError):auditor.calls(t,stream[:-1],probe,w,*args)
        with self.assertRaises(ValueError):auditor.calls(t,[dict(stream[0],kernel_ns='0')]+stream[1:],probe,w,*args)
    def test_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            (d/'data').write_text('one')
            (d/'SHA256SUMS').write_text(auditor.sha(d/'data')+'  data\n')
            auditor.freeze(d,'SHA256SUMS')
            (d/'data').write_text('two')
            with self.assertRaises(ValueError):auditor.freeze(d,'SHA256SUMS')
if __name__=='__main__':unittest.main(verbosity=2)
