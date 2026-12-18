"""Mutate copies of the export only. A negative-control violation is a valid observation."""
import copy,json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay10 as subject

class Adversarial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads((subject.RESULT/'events.json').read_bytes())

    def test_device_denial(self):
        rows=copy.deepcopy(self.data['rows'])
        self.assertTrue(rows[1]['result']['valid'])
        self.assertFalse(rows[1]['result']['authorized_and_compliant'])
        self.assertTrue(subject.check_reports(rows))

    def test_duplicate_invalid_signature_or_gap(self):
        for k,v in [('sequence',0),('sha256','xx'),('compliant',False)]:
            rows=copy.deepcopy(self.data['rows'])
            rows[0]['reports'][0][k]=v
            with self.assertRaises(ValueError):subject.check_reports(rows)
        rows=copy.deepcopy(self.data['rows'])
        rows[0]['reports'][0]['verification']['signature_verified']=False
        with self.assertRaises(ValueError):subject.check_reports(rows)
        rows=copy.deepcopy(self.data['rows'])
        rows[1]['reports'][0]['sha256']=rows[0]['reports'][0]['sha256']
        with self.assertRaises(ValueError):subject.check_reports(rows)

    def test_release(self):
        q=copy.deepcopy(self.data)
        subject.check_release(q)
        q['independent']['status']='PowerState/stopped'
        with self.assertRaises(ValueError):subject.check_release(q)

    def test_result_binding(self):
        for model in self.data['rows'][2:]:
            if not model['controller_verified']:continue
            for key,substitute in [('leaf',-1),('challenge_sha256',model['proofs'][0]['challenge_sha256']),
                                   ('result','0'*64),('live_pid',-1)]:
                q=copy.deepcopy(self.data)
                engine=next(r for r in q['rows'] if r['engine']==model['engine'])
                engine['output_witness'][key]=substitute
                with tempfile.TemporaryDirectory() as tmp,self.assertRaises(ValueError):
                    sys.modules.pop('h0',None)
                    subject.replay(q,Path(tmp)/'out')

if __name__=='__main__':unittest.main(verbosity=2)
