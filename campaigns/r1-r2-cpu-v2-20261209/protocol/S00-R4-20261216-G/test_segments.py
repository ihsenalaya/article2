"""Segment continuity and accounting checks with temporary synthetic journals."""
import tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
import segment
from controller import REFERENCES,segment_census,census

def put(p,obj):p.write_text(json.dumps(obj)+'\n')

def complete(directory,definition,n):
    root=directory/definition['series']
    root.mkdir(exist_ok=True)
    put(root/'segment.json',definition)
    put(root/'reservation.json',dict(reservation_id='lease-'+root.name))
    put(root/'qualified.json',dict(id=root.name,pilots=4))
    put(root/'restored.json',dict(runtimeclass_removed=True))
    put(root/'status.json',dict(states={'runtimeguard-'+k:['PowerState/deallocated'] for k in ('pilot','control-plane','worker-a','worker-b')}))
    plan=segment.roster()[(definition['first_block']-1)*4:]
    with (root/'ledger.jsonl').open('w') as stream:
        for i in plan[:4*n]:
            for event in ('reserved','sealed','verified'):
                stream.write(json.dumps(dict(**i,event=event,series=root.name))+'\n')
    put(root/'segment-stop.json',segment.boundary(root,plan,'offline simulation'))
    return root

class Segments(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d=Path(d.name)
        self.a=complete(self.d,segment.initial(),11)
        self.s=segment.successor(self.a)
        self.b=self.d/self.s['series']
        self.b.mkdir()
        put(self.b/'segment.json',self.s)
        put(self.b/'reservation.json',dict(reservation_id='lease2'))
    def check(self):
        with patch.object(segment,'HERE',self.b):return segment.select(self.b)
    def test_exact_fresh_suffix(self):
        self.assertEqual(self.b.name,'S00-R4-20261216-G-B02')
        self.assertEqual(self.check(),segment.roster()[44:])
        self.assertEqual(self.check()[0]['slot'],'SR4-045')
        complete(self.d,self.s,7)
        self.assertEqual(segment.successor(self.b)['first_block'],19)
        with self.assertRaisesRegex(ValueError,'closed segment'):self.check()
    def test_ledger_tamper(self):
        with (self.a/'ledger.jsonl').open('a') as f:f.write('{"event":"reserved"}\n')
        with self.assertRaisesRegex(ValueError,'open block'):self.check()
    def test_foreign_origin_and_double_lease(self):
        for diff in [dict(first_block=13),dict(first_block=11),dict(series='S00-R3-20261216-A3-02'),dict(previous_ledger_sha256='0'*64)]:
            put(self.b/'segment.json',dict(self.s,**diff))
            with self.assertRaises(ValueError):self.check()
        put(self.b/'segment.json',self.s)
        put(self.b/'reservation.json',segment.get(self.a/'reservation.json'))
        with self.assertRaisesRegex(ValueError,'reused lease'):self.check()
    def test_prior_hold(self):
        put(self.a/'HOLD.json',dict(slot='SR4-044'))
        with self.assertRaisesRegex(ValueError,'held'):self.check()
    def test_unconfirmed_shutdown(self):
        put(self.a/'status.json',dict(states={'runtimeguard-pilot':['PowerState/stopped']}))
        with self.assertRaisesRegex(ValueError,'previous lease open'):self.check()
    def test_no_partial_completion(self):
        plan=segment.roster()[:4]
        reports=[]
        for i,s in enumerate(plan):
            reports.append(dict(s,uid=i+1,container=i+1,decision=i+1,policy=i+1,trial=i+1,report=i+1,boot='one',
                                calls=1000,verified_cleanup=True,valid=True,before=0,after=0,
                                classification='effect',version=REFERENCES[s['version']]))
        self.assertEqual(segment_census(reports,plan),4000)
        with self.assertRaisesRegex(ValueError,'incomplete'):census(reports,plan)
        reports[-1]['boot']='other'
        with self.assertRaisesRegex(ValueError,'worker reboot'):segment_census(reports,plan)
        with self.assertRaisesRegex(ValueError,'partial block'):segment_census(reports[:3],plan[:3])
if __name__=='__main__':unittest.main(verbosity=2)
