"""Offline controller regression and a Linux subprocess test. No infrastructure."""
import json,sys,tempfile,unittest,subprocess,hashlib,os
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prospective as subject
import retirement

class TestTeardown(unittest.TestCase):
    def test_build(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'build'
            pin=subject.build(p)
            self.assertEqual(pin,subject.build(Path(t)/'second'))
            old=Path(t)/'ref'
            subject.a.build(old)
            for name in ['retirement.py','fence.py','h0profile.py','verified/H100-R3-20261217/h0.py']:
                self.assertEqual((p/name).read_bytes(),(old/name).read_bytes())
            text=(p/'admit6.py').read_text()
            self.assertLess(text.index("observe_state('checkpoint-start')"),text.index('fence.mark('))
            self.assertLess(text.index('fence.mark('),text.index("observe_state('checkpoint-finish')"))
            self.assertLess(text.index("observe_state('checkpoint-finish')"),text.index("note('result-fenced'"))
    def test_witness(self):
        def pod(uid='u',cid='x',restart=0,state='running'):
            return json.dumps(dict(metadata=dict(uid=uid),status=dict(containerStatuses=[
                dict(containerID='containerd://'+cid,restartCount=restart,state={state:{}})])))
        subject.witness(pod(),'u','x')
        for p in [pod(uid='v'),pod(state='terminated'),pod(restart=1),pod(cid='z')]:
            with self.assertRaises(ValueError):subject.witness(p,'u','x')
    def test_timeout(self):
        with self.assertRaises(TimeoutError):subject.wait_for_retirement(dict(engine='dummy'),.01)
    @unittest.skipUnless(os.name=='posix','SIGTERM needs a POSIX host')
    def test_process_waits(self):
        with subprocess.Popen([sys.executable,'-IB',subject.__file__,'--dummy'],stdout=subprocess.PIPE) as p:
            try:
                marker=p.stdout.readline().strip()
                line=p.stdout.readline().strip()
                self.assertEqual(marker,b'H0 awaiting retirement '+hashlib.sha256(line).hexdigest().encode())
                self.assertEqual(json.loads(line)['engine'],'simulation')
                self.assertIsNone(p.poll())
                p.terminate()
                self.assertEqual(p.wait(timeout=3),0)
                self.assertEqual(p.stdout.read(),b'')
            finally:
                if p.poll() is None:p.kill()
    def test_a9_unchanged(self):
        record=json.loads((HERE.parents[1]/'experiments'/'HCPU'/HERE.name/'events.json').read_bytes())
        v=record['rows'][-1]
        self.assertIsNone(v['boundary'])
        self.assertEqual(v['reports'][-1]['authorization'],'unknown')
        self.assertFalse(v['reports'][-1]['valid'])
        self.assertEqual(record['exit'],1)

if __name__=='__main__':unittest.main(verbosity=2)
