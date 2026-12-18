"""Private Pod replay is optional. No control plane or hardware access."""
import sys,json,unittest,tempfile,runpy,types,shutil
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble9 as a
import candidate
from guard6 import need

def replay_manifest(spec,guard,pin):
    old=deepcopy(spec)
    ctr,=old['containers']
    before={v['name']:v['value'] for v in ctr['env']}
    a.original.pod_check(old,before['RG_H0_STACK_SHA256'])
    for k in a.PINS:need(k not in before,"duplicate profile input")
    new=deepcopy(old)
    env=new['containers'][0]['env']
    env[:]=[v for v in env if v['name'] not in a.original.env(before['RG_H0_STACK_SHA256'])]
    env.extend(dict(name=k,value=v) for k,v in guard.env(pin).items())
    guard.pod_check(new,pin)
    def reject(spec):
        try:guard.pod_check(spec,pin)
        except ValueError:return
        raise AssertionError('unsafe admission')
    reject(old)
    for k in guard.env(pin):
        for mode in ('omit','duplicate','change'):
            copy=deepcopy(new)
            entries=copy['containers'][0]['env']
            variable,=[v for v in entries if v['name']==k]
            if mode=='omit':entries.remove(variable)
            if mode=='duplicate':entries.append(variable.copy())
            if mode=='change':variable['value']='1' if k.startswith('VLLM') else '/etc/inputrc'
            reject(copy)
    return 16

class Launch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root=Path(temp.name)/'out'
        cls.inv=a.build(cls.root)
        cls.guard=a.load_guard(cls.root)
        cls.pin=(cls.root/'stack-pin').read_text()
        cls.model=types.SimpleNamespace(**runpy.run_path(str(cls.root/'verified/H100-R3-20261217/h0.py')))

    def test_build(self):
        self.assertEqual(self.inv,a.build(self.root.parent/'repeat'))
        self.assertEqual(self.pin,'64c52b9d8b3e052cc1bdfee7a9c79d95ebf6ef6f219437bf8fc6eae0b75a06e8')
        self.assertEqual(self.guard.env(self.pin),dict(a.PINS,RG_H0_PROFILE=a.PROFILE,RG_H0_STACK_SHA256=self.pin))
        self.assertIn('g.env(STACK)',(self.root/'admit6.py').read_text())
        self.assertIn("g.env_check(cfg['process']['env'],pin)",(self.root/'sample.py').read_text())
    def test_pod_changes(self):
        self.assertEqual(replay_manifest(candidate.example(),self.guard,self.pin),16)
    def test_oci(self):
        req=dict(self.guard.RUNTIME,**self.guard.env(self.pin))
        for k in req:
            with self.assertRaises(ValueError):
                self.guard.env_check([n+'='+v for n,v in req.items() if n!=k],self.pin)
        self.guard.env_check([n+'='+v for n,v in req.items()],self.pin)
    def test_dispatch_before_import(self):
        for k in a.PINS:
            with patch.dict('os.environ',dict(a.PINS,**{k:'wrong'}),clear=True):
                with self.assertRaisesRegex(ValueError,'unapproved H0'):
                    self.model._sentinel('vllm',None)
    def test_no_new_permissions(self):
        p=types.SimpleNamespace(**runpy.run_path(str(self.root/'h0profile.py')))
        rules=p.signed('/usr/bin/python3.12',p.GPU,p.TOOLS)
        self.guard.rule_check(rules)
        for k in ['/usr/sbin/ip','/usr/local/cuda/bin/nvcc','/bin/sh']:
            self.assertNotIn(k,rules['exec_policy_request']['allowed_exec_paths'])
        self.assertNotIn('/etc/inputrc',rules['file_policy_request']['allowed_file_paths'])
        self.assertIn('/dev/null',rules['file_policy_request']['allowed_file_paths'])
        old=self.root.parent/'old'
        a.assemble8.build(old)
        self.assertEqual((self.root/'h0profile.py').read_bytes(),(old/'h0profile.py').read_bytes())
        lab=types.SimpleNamespace(**runpy.run_path(str(old/'verified/H100-R3-20261217/h0.py')))
        self.assertEqual(lab.OPTIONS,self.model.OPTIONS)
        self.assertEqual(lab.fixed_ids(),self.model.fixed_ids())
        self.assertEqual(lab.ENV,self.model.ENV)
    def test_client_marker(self):
        text='Using FLASH_ATTN attention backend\nUsing FlashAttention version 3\nSkipping FlashInfer autotune because it is disabled.\nNVIDIA Confidential Computing detected; using explicit host-to-device copies'
        with self.assertRaises(ValueError):self.guard.check_output('vllm',text,complete=True)
        self.guard.check_output('vllm',text+'\n'+a.MARK,complete=True)
    def test_stack_mutation(self):
        folder=self.root.parent/'mutant'
        shutil.copytree(self.root/'verified',folder)
        with (folder/'H100-R5-20261217/preflight.py').open('ab') as f:f.write(b'\n')
        with self.assertRaises(ValueError):self.guard.verify_stack(folder,self.pin)
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--manifest':
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'out'
            a.build(root)
            for path in sys.argv[2:]:
                count=replay_manifest(json.loads(Path(path).read_bytes())['spec'],a.load_guard(root),(root/'stack-pin').read_text())
                print("previous template mutations rejected",count)
    else:unittest.main(verbosity=2)
