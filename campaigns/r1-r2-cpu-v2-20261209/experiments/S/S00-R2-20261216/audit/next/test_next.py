import json,tempfile,pathlib,subprocess,sys,unittest
from fixture import build
from supervise import owner,run,child
root=pathlib.Path(__file__).resolve().parents[2]
def get(path):return json.loads(path.read_bytes())
class TestNext(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lock=pathlib.Path(self.temp.name)/'lock'
        self.events=[]
        self.active=lambda:'start' in self.events
        self.step=lambda label:lambda:self.events.append(label)
        self.images=get(root/'images.json')
    def exercise(self,task):
        run(self.lock,self.active,[self.step('start'),task,self.step('next')],self.step('release'),self.step('confirm'))
    def test_s2_exact(self):
        d=root.parent/'S00-R1-20261216-Q2/records/S-003'
        a=get(d/'slot.json')
        self.assertEqual((a['version'],a['condition']),('baseline','S2'))
        name='rgs-check-123456abcdef'
        pod,rbac=build(name,a['trial'],self.images)
        self.assertEqual(pod,json.loads((d/'fixture.json').read_text().replace(a['name'],name)))
        self.assertEqual(len(rbac),2)
        self.assertEqual(rbac[0]['rules'],[dict(apiGroups=['aiops.imperium.io'],resources=['runtimesecuritypolicies'],resourceNames=[name],verbs=['get'])])
        self.assertIn('--hold=0s',pod['spec']['initContainers'][0]['args'])
    def test_no_formal_name(self):
        with self.assertRaises(ValueError):build('rgs-s-003-ada27ecf','a'*32,self.images)
    def test_boundary_stop(self):
        with self.assertRaises(subprocess.CalledProcessError):self.exercise(child([sys.executable,'-c','raise SystemExit(75)'],5))
        self.assertEqual(self.events,['start','release','confirm'])
    def test_success(self):
        self.exercise(self.step('measure'))
        self.assertEqual(self.events,['start','measure','next','release','confirm'])
    def test_clock_fault(self):
        def stop():raise ValueError('clock discontinuity')
        with self.assertRaises(ValueError):self.exercise(stop)
        self.assertEqual(self.events,['start','release','confirm'])
    def test_interrupt(self):
        def stop():raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):self.exercise(stop)
        self.assertEqual(self.events,['start','release','confirm'])
    def test_existing(self):
        self.events.append('start')
        with self.assertRaises(RuntimeError):self.exercise(self.step('wrong'))
        self.assertEqual(self.events,['start'])
    def test_no_concurrent_owner(self):
        with owner(self.lock):
            with self.assertRaises(BlockingIOError):self.exercise(self.step('wrong'))
        self.assertFalse(self.events)
    def test_timeout(self):
        with self.assertRaises(subprocess.TimeoutExpired):self.exercise(child([sys.executable,'-c','import time;time.sleep(3)'],.1))
        self.assertEqual(self.events,['start','release','confirm'])
if __name__=='__main__':unittest.main(verbosity=2)
