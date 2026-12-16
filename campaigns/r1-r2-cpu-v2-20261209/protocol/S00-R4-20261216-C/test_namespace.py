"""Simulated pre-admission paths. No cluster, network or real Pods."""
import json,tempfile,textwrap,unittest
from pathlib import Path
import namespace_ready as gate
import prepare

NAME='rgs-pilot-01-123abcd0'
NS='run-'+NAME

def obj(account=True,ca='cert',**meta):
    m=dict(name='default' if account else 'kube-root-ca.crt',namespace=NS,uid='u',resourceVersion='21')
    m.update(meta)
    return json.dumps(dict(kind='ServiceAccount' if account else 'ConfigMap',metadata=m,
                      data={'ca.crt':ca} if not account else {})).encode()

class Namespace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.dir=Path(cls.tmp.name)/prepare.HERE.name
        emitted=prepare.generate(cls.dir)
        assert emitted==json.loads((prepare.HERE/'checks/generated.json').read_text())
        cls.pilot=(cls.dir/'pilot.py').read_text()
        cls.controls=(cls.dir/'controls.py').read_text()
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_namespace_missing_no_retry_after_deadline(self):
        time=[0]
        def wait(_):time[0]+=1_000_000_000
        calls=[]
        def missing(*a):calls.append(a);return b''
        with self.assertRaisesRegex(RuntimeError,'prerequisites'):
            gate.ready(missing,NS,False,clock=lambda:time[0],pause=wait)
        self.assertEqual(len(calls),15)
        self.assertTrue(all(c[2:5]==('get','serviceaccount','default') for c in calls))
    def test_wrong_namespace_lost_identity_deleted_or_denied(self):
        for attrs in [dict(namespace='other'),dict(name='someone'),dict(uid=''),dict(deletionTimestamp='now')]:
            with self.assertRaises(ValueError):gate.ready(lambda *a:obj(**attrs),NS,False)
        def denied(*a):raise PermissionError()
        with self.assertRaises(PermissionError):gate.ready(denied,NS,True)
        with self.assertRaises(ValueError):gate.ready(denied,'default',True)
    def test_delayed_projected_ca(self):
        values=iter([obj(),obj(False,ca=''),obj(),obj(False)])
        result=gate.ready(lambda *a:next(values),NS,True,pause=lambda dt:None)
        self.assertEqual(result['reads'],4)
        self.assertEqual(set(result['objects']),{'configmap','serviceaccount'})
        self.assertNotIn('cert',json.dumps(result))
    def test_remote_upload_and_retrieval(self):
        self.assertIn("(here/'namespace_ready.py','namespace_ready.py')",(self.dir/'setup.py').read_text())
        self.assertIn("allowed={'namespace-ready.json',",(self.dir/'orchestrate.py').read_text())
        self.assertIn("slot.json namespace-ready.json setup.json",(self.dir/'controller.py').read_text())
    def test_emitted_pilot_all_arms_single_admission(self):
        code=self.pilot
        pre=textwrap.dedent(code[code.index("    kub('create','namespace',ns)"):code.index('    port=32182')])
        one=next(line.lstrip() for line in code.splitlines() if line.startswith("    initial=json.loads(kub('create'"))
        self.assertEqual(code.count(one),1)
        self.assertLess(code.index('namespace_ready(kub'),code.index("for resource,namespace in"))
        self.assertLess(code.index("for resource,namespace in"),code.index(one))
        images={'common-probe':'probe','revision-runtime-guard-launcher':'launcher','baseline-runtime-guard-launcher':'launcher'}
        for arm in ['baseline','revision']:
            for case in ['S1','S2']:
                events=[]
                def kub(*a,body=None):
                    if a[0]=='create':
                        if a[1]=='namespace':events.append('Namespace');return b''
                        events.append(json.loads(body)['kind'])
                        if events[-1]=='Pod':raise RuntimeError('admission failed')
                        return b''
                    events.append(a[3])
                    if events.count('serviceaccount')==1:return b''
                    return obj(a[3]=='serviceaccount')
                env=dict(kub=kub,name=NAME,ns=NS,arm=arm,case=case,images=images,worker='test',
                         trial='token',pilot='test',json=json,put=lambda f,v:events.append(f))
                with self.assertRaisesRegex(RuntimeError,'admission failed'):exec(pre+one,env)
                expected=['Namespace']+(['Role','RoleBinding'] if case=='S2' else [])
                expected+=['serviceaccount','serviceaccount']+(['configmap'] if case=='S2' else [])
                self.assertEqual(events,expected+['namespace-ready.json','fixture.json','Pod'])
                self.assertEqual('initContainers' in env['fixture']['spec'],case=='S2')
    def test_emitted_control_paths(self):
        code=self.controls
        pre=textwrap.dedent(code[code.index("    ns='run-'+name"):code.index('    trial=secrets.')])
        for case in ['sc02','sc03','sc04','sc08']:
            commands=[]
            def kub(cmd):
                commands.append(cmd);return obj()
            results=[]
            exec(pre,dict(kub=kub,name=NAME,case=case,d=Path('unused'),write=lambda p,v:results.append(v)))
            self.assertEqual(commands[0],'create namespace '+NS)
            self.assertEqual(commands[1].split()[2:5],['get','serviceaccount','default'])
            self.assertEqual(results[0]['launcher'],False)
        self.assertLess(code.index('namespace_ready(lambda'),code.index("kub('create -f - -ojson'"))

if __name__=='__main__':unittest.main()
