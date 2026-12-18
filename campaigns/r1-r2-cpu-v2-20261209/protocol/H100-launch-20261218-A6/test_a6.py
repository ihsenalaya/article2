"""Only offline regression tests. No external service, inference or hardware."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from copy import deepcopy
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble,guard6 as g

def module(name,file):
    spec=importlib.util.spec_from_file_location(name,file)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root=Path(temp.name)/"release"
        cls.pin=assemble.prepare(cls.root)
        cls.lab=cls.root/"verified"/assemble.R3
        cls.h=module("lab",cls.lab/"h0.py")
        cls.policy=module("h0policy",cls.root/"h0profile.py")

    def test_build(self):
        second=self.root.parent/"other"
        self.assertEqual(self.pin,assemble.prepare(second))
        for f in self.root.rglob('*'):
            if f.is_file():self.assertEqual(f.read_bytes(),(second/f.relative_to(self.root)).read_bytes())
        with self.assertRaises(FileExistsError):assemble.prepare(self.root)
        self.assertEqual(self.pin,"d3b0185bd5b59b1f76514006352d9efe83494de4262d50c2c99fc8759246e664")

    def test_pinned_implementation(self):
        original=module("original",HERE.parent/assemble.R3/"h0.py")
        self.assertEqual(self.h.OPTIONS,dict(original.OPTIONS,enable_flashinfer_autotune=False))
        self.assertIs(self.h.OPTIONS["enable_flashinfer_autotune"],False)
        self.assertEqual(self.h.fixed_ids(),original.fixed_ids())
        self.assertEqual(self.h.ENV,original.ENV)
        self.assertEqual(self.h.IMAGE,g.IMAGE)
        self.assertIn("**OPTIONS)",(self.lab/"h0.py").read_text())

    def test_mounted_code_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"tree"
            pin=assemble.prepare(out)
            f=out/"verified"/assemble.R3/"h0.py"
            f.write_bytes(f.read_bytes().replace(b"autotune=False",b"autotune=True"))
            with self.assertRaises(ValueError):g.verify_stack(out/"verified",pin)

    def test_executables(self):
        p=self.policy
        rules=p.signed("/usr/bin/python3.12",p.GPU,p.TOOLS)
        g.rule_check(rules)
        base=module('old',assemble.A5/"profile.py")
        before=base.signed("/usr/bin/python3.12",p.GPU,p.TOOLS)
        for group,key in [("exec_policy_request","allowed_exec_paths"),("file_policy_request","allowed_file_paths")]:
            self.assertLessEqual(set(rules[group][key]),set(before[group][key]))
        for exe in g.BLOCKED_EXE:
            changed=deepcopy(rules)
            changed["exec_policy_request"]["allowed_exec_paths"].append("/bin/"+exe)
            with self.assertRaises(ValueError):g.rule_check(changed)
        rules['exec_policy_request']['enforcement_mode']='audit'
        with self.assertRaises(ValueError):g.rule_check(rules)

    def pod(self):
        return dict(runtimeClassName="nvidia",containers=[dict(image=g.IMAGE,name="vllm",
            command=["/usr/bin/python3.12","-I","-B","/opt/rg-dispatch.py"],
            args=["H0-vllm","/models/Qwen2.5-7B-Instruct"],resources={"limits":{"nvidia.com/gpu":"1"}},
            env=[dict(name=k,value=v) for k,v in {**g.RUNTIME,**g.env(self.pin)}.items()])])

    def test_pod_changes(self):
        spec=self.pod()
        g.pod_check(spec,self.pin)
        for key,value in [('image','latest'),('command',['sh']),('args',['E10','/models/Qwen2.5-7B-Instruct']),
                ('envFrom',[{}]),('resources',{'limits':{'nvidia.com/gpu':'0'}})]:
            obj=deepcopy(spec)
            obj['containers'][0][key]=value
            with self.assertRaises(ValueError):g.pod_check(obj,self.pin)
        for changes in [dict(hostPID=True),dict(initContainers=[{}]),dict(runtimeClassName='runc')]:
            with self.assertRaises(ValueError):g.pod_check(dict(spec,**changes),self.pin)

    def test_overrides(self):
        entries=[i["name"]+"="+i["value"] for i in self.pod()["containers"][0]["env"]]
        for extra in g.FORBIDDEN:
            with self.assertRaises(ValueError):g.env_check(entries+[extra+"=cuda_event"],self.pin)
        for i,k in enumerate(entries):
            for bad in [entries+[k],entries[:i]+entries[i+1:],entries[:i]+[k+'0']+entries[i+1:]]:
                with self.assertRaises(ValueError):g.env_check(bad,self.pin)

    def test_runtime_evidence(self):
        m=["Using FLASH_ATTN attention backend","Using FlashAttention version 3",
           "Skipping FlashInfer autotune because it is disabled.",
           "NVIDIA Confidential Computing detected; using explicit host-to-device copies"]
        def check(lines):return g.check_output("vllm","\n".join(lines),complete=True)
        self.assertTrue(all(check(m).values()))
        for i in range(len(m)):
            with self.assertRaises(ValueError):check(m[:i]+m[i+1:])
        for line in ["flashinfer_globaltimer", "falling back to cudaEvent","CUDA error:","H0 held",
                     "[Autotuner]: autotuning process starts", "PermissionError:","device-side assert"]:
            with self.assertRaises(ValueError):check(m+[line])

    def test_denial_and_signature(self):
        valid=dict(sequence=1,valid=True,compliant=True,conformance="conform",authorization="authorized")
        retired=dict(valid,sequence=2,compliant=False,authorization="revoked")
        g.close_reports([valid,retired])
        for bad in [[valid],[valid,valid],[retired,valid],[valid,dict(retired,sequence=3)],
                    [dict(valid,valid=False),retired],[dict(valid,compliant=False),retired],
                    [valid,dict(retired,conformance='violation')],[valid,dict(retired,authorization='unknown')]]:
            with self.assertRaises(ValueError):g.close_reports(bad)

    def test_synthetic_numerics(self):
        h=self.h
        value=dict(engine="vllm",labels=h.LABELS,input_ids=h.fixed_ids(),token_ids=[[32],[33],[34],[32]],
                   cuda_sentinel=True,finite=True,gpu="NVIDIA H100 NVL",cuda="13.0",versions=h.resolved_stack()["packages"])
        g.validate_result("vllm",value,h)
        self.assertFalse(h.compare(dict(value,engine="transformers"),value)["hardware_binding_verified"])
        for change in [dict(token_ids=[[32]]*4),dict(labels=[]),dict(engine="transformers"),
                       dict(finite=False),dict(input_ids=[]),dict(cuda_sentinel=False),dict(cuda="13.2")]:
            with self.assertRaises(ValueError):g.validate_result("vllm",dict(value,**change),h)

if __name__=="__main__":unittest.main(verbosity=2)
