"""Small, offline, synthetic checks. Does not call Docker, Azure, WSL or a GPU."""
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import tarfile
import unittest
from unittest.mock import patch, Mock

import h0
import image_scan
import model_adapter
import node_check
import preflight
import stage_model
import subprocess, sys

def sample(version=3):
    key={2:"io.containerd.grpc.v1.cri",3:"io.containerd.cri.v1.runtime"}[version]
    config=f'''version = {version}
[plugins."{key}".containerd.runtimes.nvidia]
runtime_type = "io.containerd.runc.v2"
[plugins."{key}".containerd.runtimes.nvidia.options]
BinaryName = "/test/nvidia"
'''.encode()
    versions=dict.fromkeys(("kernel","k3s","containerd","toolkit","plugin","vbios","firmware"),"synthetic")
    versions["driver"]="lab-driver"
    pins=dict(versions=versions,node="n",uid="u",boot="b",leaf=3,gpu="g",runtime_binary="/test/nvidia",
              rendered_sha256=hashlib.sha256(config).hexdigest(),runtime_sha256="1"*64,hook_sha256="2"*64,
              agent_image_sha256="3"*64,plugin_image_sha256="4"*64)
    obs=copy.deepcopy(pins)
    obs.update(module_disk="lab-driver",module_loaded="lab-driver",smi_driver="lab-driver",
               module_signature_trusted=True,secure_boot=True,guest_snp=True,vtpm=True,gpu_cc_on=True,
               gpu_ready=True,btf=True,cgroup_v2=True,no_concurrent_driver=True,network_before=True,
               network_after=True,hook_failure_blocks=True,agent_loss_blocks=True,provisional_deny=True,
               lsm_host="capability,bpf",lsm_agent="capability,bpf\n",allocated_gpu="g",pod_gpu="g",
               attested_gpu="g",assignment_verified=True,pod_image=h0.IMAGE,image_id=h0.IMAGE.split("@")[1],
               gpu_limit=1,pod_runtime="nvidia",runtime_class_handler="nvidia",runtime_class_name="nvidia",
               decision_runtime="nvidia",nvidia_injected=True,oci_hook_mandatory=True,clock="CLOCK_MONOTONIC",
               startup_ns=dict(provisional=1,d_checked=2,p_verified=3,effective=4,released=5,app_exec=6,device_open=7))
    return obs,pins,config

class Host(unittest.TestCase):
    def test_two_rendered_config_formats(self):
        for v in (2,3):
            verdict=node_check.assess(*sample(v))
            self.assertTrue(verdict["observations_consistent"])
            self.assertFalse(verdict["hardware_verified"] or verdict["may_start"])
    def test_edited_toml(self):
        obs,pins,config=sample()
        with self.assertRaises(ValueError):node_check.assess(obs,pins,config+b"\n")
    def test_premature_execution(self):
        for t in (3,4,5):
            obs,pins,config=sample()
            obs["startup_ns"]["app_exec"]=t
            with self.assertRaises(ValueError):node_check.assess(obs,pins,config)

def reject(field,val):
    def test(self):
        obs,pins,config=sample()
        obs[field]=val
        with self.assertRaises(ValueError):node_check.assess(obs,pins,config)
    return test

for k,v in dict(lsm_host="apparmor,nobpf",lsm_agent="",module_loaded="other",gpu_cc_on=False,
    network_after=False,btf=False,secure_boot=False,hook_failure_blocks=False,agent_loss_blocks=False,
    pod_gpu="unallocated",assignment_verified=False,decision_runtime="runc",oci_hook_mandatory=False,
    nvidia_injected=False,clock="CLOCK_REALTIME",gpu_limit=True,boot="changed",hook_sha256="b"*64,
    image_id="latest",module_signature_trusted=False).items():
    setattr(Host,"test_reject_"+k,reject(k,v))

class Packaging(unittest.TestCase):
    def test_docker_manifest_counts(self):
        image=json.loads((h0.HERE/"evidence/digests.json").read_bytes())
        self.assertEqual(image["image"],h0.IMAGE)
        self.assertEqual(len(image["layers"]),40)
        self.assertEqual(sum(layer["size"] for layer in image["layers"]),10036518499)
        raw=(h0.HERE/"evidence/manifest.json").read_bytes()
        self.assertEqual("sha256:"+hashlib.sha256(raw).hexdigest(),image_scan.MANIFEST)
        layers=json.loads(raw)["layers"]
        self.assertEqual([(x["sha256"],x["size"]) for x in image["layers"]],
                         [(x["digest"][7:],x["size"]) for x in layers])
        # The official image uses one entrypoint layer at two positions.
        self.assertEqual(layers[15]["digest"],layers[16]["digest"])
        self.assertEqual(len(set(x["digest"] for x in layers)),39)

    def test_scanner_on_both_layouts(self):
        for kind in ("site-packages","dist-packages"):
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode="w:gz") as t:
                for path in (kind+"/vllm-0.34.0.dist-info/METADATA",kind+"/vllm/envs.py"):
                    data=b"VLLM_CONFIDENTIAL_COMPUTE"
                    item=tarfile.TarInfo("usr/local/lib/python3.12/"+path)
                    item.size=len(data)
                    t.addfile(item,io.BytesIO(data))
            raw=buf.getvalue()
            meta=dict(size=len(raw),digest="sha256:"+hashlib.sha256(raw).hexdigest())
            entries=image_scan.scan(io.BytesIO(raw),meta)["entries"]
            self.assertIn(["vllm","0.34.0"],list(entries.values()))
            self.assertEqual(len(entries),2)
            with self.assertRaises(ValueError):image_scan.scan(io.BytesIO(raw),dict(meta,digest="sha256:"+"a"*64))

    def test_unresolved_stack_cannot_pass(self):
        with patch.object(Path,"read_bytes",return_value=b'{"complete":false}'):
            with self.assertRaisesRegex(ValueError,"unresolved"):h0.resolved_stack()

    def test_partial_model_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): h0.verified_model(Path(d),h0.MODEL)

    def test_ledger_requires_expected_existing_path(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): preflight.consume(Path(d)/"missing",{})
    def test_duplicate_key(self):
        with self.assertRaises(ValueError):preflight.strict_load(b'{"a":1,"a":2}')
    def test_legacy_runner_and_cc_disabled(self):
        for k in ("VLLM_USE_V2_MODEL_RUNNER","VLLM_CONFIDENTIAL_COMPUTE"):
            with patch.dict(h0.os.environ,{k:"0"}):
                with self.assertRaises(ValueError):h0.setup_environment()
    def test_deferred_low_memory(self):
        with patch.object(stage_model,"memory_guard",side_effect=RuntimeError("memory")),patch.object(stage_model,"docker") as call:
            with self.assertRaises(RuntimeError):stage_model.run(None,False)
            call.assert_not_called()
    def test_stage_isolated(self):
        args=stage_model.helper("test")
        self.assertTrue({"--network=none","--memory=128m","--cap-drop=ALL","--read-only","--pull=never"}<=set(args))
        compile(stage_model.STORE,"store","exec")
    def test_token_drift_in_engine(self):
        llm=Mock()
        llm.generate.return_value=[Mock(prompt_token_ids=[11])]
        with self.assertRaisesRegex(ValueError,"input mismatch"):h0.predict(llm,Mock(),None,[12])
    def test_score_nan(self):
        llm=Mock()
        item=Mock(token_ids=[32],logprobs=[{32:Mock(logprob=float("nan"))}])
        llm.generate.return_value=[Mock(prompt_token_ids=[11],outputs=[item])]
        with self.assertRaisesRegex(ValueError,"non-finite scores"):h0.predict(llm,Mock(),None,[11])
    def test_synthetic_batch(self):
        ids=[str(x) for x in range(10)]
        batch=[dict(id=i,text="toy") for i in ids]
        result=model_adapter.classify(batch,ids,lambda _:("A",9,[32],0.0))
        self.assertEqual([x["id"] for x in result],ids)
        with self.assertRaises(ValueError):model_adapter.classify(batch[::-1],ids,Mock())

    def test_refuse_decoded_label_mismatch(self):
        ids=[str(i) for i in range(10)]
        batch=[dict(id=i,text="toy") for i in ids]
        with self.assertRaises(ValueError):
            model_adapter.classify(batch,ids,lambda _:("B",9,[32],0.0))

    def test_staging_fragments(self):
        # Exercise the actual in-container stdin protocol with tiny files only.
        data=b"short synthetic blob"
        spec={"files":[dict(name="model",size=len(data),git_blob="unused",sha256=hashlib.sha256(data).hexdigest())]}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=stage_model.STORE.replace("Path('/cache')","Path("+repr(d)+")")
            def run(chunk,write=True):
                cmd=[sys.executable,"-IB","-c",script,json.dumps(spec)]
                if write:cmd.append("model")
                return subprocess.run(cmd,input=chunk,capture_output=True,timeout=15)
            self.assertEqual(run(data[:3]).returncode,3)
            self.assertFalse((root/"model").exists())
            result=run(data[3:])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout.strip(),b"3")
            self.assertEqual(run(b"",False).returncode,0)
            self.assertEqual(run(b"").stdout.strip(),b"cached")
            (root/"model").write_bytes(data[:-1]+b"z")
            self.assertNotEqual(run(b"",False).returncode,0)
            self.assertEqual((root/"model").read_bytes()[-1:],b"z")
