"""Protocol checks with synthetic byte strings. No contact with a cluster."""
import base64, json, unittest, tempfile, tarfile, io
from pathlib import Path
import pilot, verify, plan

class Replay(unittest.TestCase):
    def row(self,data,status=200):
        return dict(kind='log',status=status,bytes_b64=base64.b64encode(data).decode())
    def test_api_retry(self):
        r,meta=verify.pick_log([self.row(b'',500),self.row(b'{"x":1}\n')],['2011 stdout F {"x":1}'])
        self.assertEqual((r,meta),({'x':1},dict(api=True,cri=True,reads=2)))
    def test_reread(self):
        r,meta=verify.pick_log([self.row(b'{"x":1}')]*2,[])
        self.assertEqual(meta['reads'],2)
    def test_cri_only(self):
        self.assertEqual(verify.pick_log([self.row(b'',404)],['2011 stdout F {"x":1}'])[0],{'x':1})
    def test_disagree(self):
        with self.assertRaises(ValueError):
            verify.pick_log([self.row(b'{"x":2}')],['2011 stdout F {"x":1}'])
    def test_no_log(self):
        with self.assertRaises(ValueError):verify.pick_log([self.row(b'')],[])
    def test_plan(self):
        self.assertEqual(len(plan.slots()),15)
        self.assertEqual(sum(r['concurrency'] for r in plan.slots()),305)
    def test_manifest(self):
        sample=pilot.manifest(dict(launcher='foo',workload='bar',namespace='a3',id='testing'),'pod')
        sp=sample['spec']
        self.assertFalse(sp['automountServiceAccountToken'])
        self.assertEqual(len(sp['containers']),1)
        self.assertIn('--poll-interval=100ms',sp['initContainers'][0]['args'])
        self.assertEqual(sp['restartPolicy'],'Never')
    def test_tar_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=root/'a.tar.gz'
            with tarfile.open(p,'w:gz') as f:
                h=tarfile.TarInfo('payload');h.size=1
                f.addfile(h,io.BytesIO(b'x'))
            with self.assertRaises(ValueError):verify.read_tar(p,root,{'payload':verify.sha(b'y')})
