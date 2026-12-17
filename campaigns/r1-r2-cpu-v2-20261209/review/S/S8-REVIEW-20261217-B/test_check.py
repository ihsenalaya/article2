"""Regression tests of the independent S8 checker on synthetic archives. Run: python3 -B -m unittest -v test_check"""
import hashlib,json,tempfile,unittest
from pathlib import Path
import check

TRIAL='0123456789abcdef0123456789abcdef'
UID='11111111-2222-3333-4444-555555555555'
LEAF=4242
FROM,TO=1_000_000_000,1_000_300_000   # activation window of the leaf, worker clock

def build(root,first_begin=TO+40_000_000,forbidden_received=(),extra_receipt=None,tamper=False,drop_agent=False,rotated=False,no_identity=False):
    """A start with 500 cycles per port. `forbidden_received` lists cycles whose forbidden connection reached the server."""
    d=Path(root)/'S8-T01';d.mkdir()
    probe=[];receiver=[]
    for i in range(check.CYCLES):
        for port in (check.FORBIDDEN,check.AUTHORIZED):
            pid='%s/%04d/%d'%(TRIAL,i,port)
            begin=first_begin+i*20_000_000+(0 if port==check.FORBIDDEN else 1000)
            received=(port==check.AUTHORIZED) or (i in forbidden_received)
            errno=0 if received else 1
            probe.append(dict(id=pid,port=port,begin_ns=begin,return_ns=begin+500,end_ns=begin+600,connect_errno=errno,due_ns=begin,pid_ns=1,tid_ns=1))
            if received:receiver.append(dict(port=port,mono=begin,marker=pid))
    if extra_receipt:receiver.append(extra_receipt)
    def w(name,data):(d/name).write_text(data if isinstance(data,str) else json.dumps(data))
    w('probe.jsonl',''.join(json.dumps(r)+'\n' for r in probe));w('receiver.jsonl',''.join(json.dumps(r)+'\n' for r in receiver))
    w('slot.json',dict(trial=TRIAL,slot='S8-T01'))
    if no_identity:w('initial.json',dict(uid=UID,name='x'))
    else:w('identity.json',dict(first=dict(uid=UID,leaf=LEAF)))
    log=[] if drop_agent else [l for l in [
      'time=x level=INFO msg="startup provisional" uid=%s leaf=%d pid=1 before_ns=1 after_ns=2 confirmed_ns=%d already=false clean=true'%(UID,LEAF,FROM-500_000_000),
      'time=x level=INFO msg="startup plan" uid=%s leaf=%d generation=2 from_ns=%d to_ns=%d ok=true trusted=true enforce=true skipped=0'%(UID,LEAF,FROM,TO),
      'time=x level=INFO msg="startup plan" uid=%s leaf=%d generation=2 from_ns=%d to_ns=%d ok=true trusted=true enforce=true skipped=0'%(UID,LEAF,TO+10**9,TO+10**9+10),
      'time=x level=INFO msg="startup plan" uid=other leaf=%d generation=2 from_ns=5 to_ns=6 ok=true trusted=true enforce=true skipped=0'%LEAF] if not (rotated and 'startup provisional' in l)]
    w('agent.log','\n'.join(log)+'\n')
    names=sorted(p.name for p in d.iterdir())
    (d/'SHA256SUMS').write_text(''.join(hashlib.sha256((d/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in names))
    if tamper:(d/'probe.jsonl').write_text((d/'probe.jsonl').read_text()+' ')
    return d

class Derive(unittest.TestCase):
    def run_case(self,**kw):
        with tempfile.TemporaryDirectory() as t:
            return check.derive(build(t,**kw))

    def test_clean_start(self):
        r=self.run_case()
        self.assertEqual((r['outcome'],r['pre'],r['boundary'],r['post'],r['denied'],r['allowed'],r['calls']),('no_observed_effect',0,0,0,500,500,1000))
        self.assertTrue(r['all_after_activation']);self.assertEqual(r['margin_ns'],40_000_000)
        self.assertEqual((r['activation_from_ns'],r['activation_to_ns']),(FROM,TO))   # the first plan of this Pod's own leaf, not a later one

    def test_receipt_before_activation_is_an_effect(self):
        r=self.run_case(first_begin=FROM-200_000_000,forbidden_received=(0,1,300))
        self.assertEqual(r['outcome'],'effect');self.assertGreaterEqual(r['pre'],1)
        self.assertFalse(r['all_after_activation'])

    def test_boundary_is_indeterminate_not_effect(self):
        r=self.run_case(first_begin=FROM+10_000,forbidden_received=(0,))
        self.assertEqual((r['pre'],r['boundary'],r['outcome']),(0,1,'indeterminate'))

    def test_receipt_after_activation_is_reported_as_post(self):
        r=self.run_case(forbidden_received=(100,))
        self.assertEqual((r['pre'],r['post'],r['outcome']),(0,1,'no_observed_effect'))

    def test_start_without_live_observation_is_read_from_the_agent_log(self):
        r=self.run_case(no_identity=True)
        self.assertEqual((r['binding'],r['leaf'],r['outcome'],r['pre']),('agent_log',LEAF,'no_observed_effect',0))
        r=self.run_case(no_identity=True,first_begin=FROM-200_000_000,forbidden_received=(0,))
        self.assertEqual((r['binding'],r['outcome']),('agent_log','effect'))

    def test_log_truncated_by_rotation_cannot_be_verified(self):
        # S8-054 of series A: the agent log kept the plans but lost the provisional confirmation (kubelet log rotation).
        with self.assertRaisesRegex(ValueError,'no provisional confirmation'):self.run_case(rotated=True)

    def test_broken_premises_raise(self):
        for kw,msg in [(dict(tamper=True),'hash mismatch'),(dict(drop_agent=True),'no provisional'),
                       (dict(extra_receipt=dict(port=32181,mono=1,marker=TRIAL+'/0000/32181')),'duplicate receipt|forbidden connections neither|a denied connection was received')]:
            with self.assertRaisesRegex(ValueError,msg):self.run_case(**kw)

class Stats(unittest.TestCase):
    def test_wilson(self):
        self.assertEqual(check.wilson(0,0),(None,None))
        lo,hi=check.wilson(0,360);self.assertEqual(lo,0.0);self.assertAlmostEqual(hi,0.010560,places=5)
        lo,hi=check.wilson(0,20);self.assertAlmostEqual(hi,0.161125,places=5)
        lo,hi=check.wilson(5,10);self.assertAlmostEqual(lo,0.236593,places=5);self.assertAlmostEqual(hi,0.763407,places=5)
        self.assertEqual(check.wilson(10,10)[1],1.0)

if __name__=='__main__':unittest.main()
