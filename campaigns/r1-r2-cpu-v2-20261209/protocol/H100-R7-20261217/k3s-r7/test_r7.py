"""Replay actual input records and separately constructed synthetic Pod/OCI records."""
import copy
import hashlib
import json
import os
from pathlib import Path
import tomllib
import unittest
from unittest.mock import patch

import plugin_gate as pg
import h0_entry
import prepare as prep

BASE=pg.BUNDLES[0]
CID="a"*64
BOOT="12345678-9abc-4def-b123-123456789abc"
UID="12345678-9abc-4def-b123-123456789abd"
OWNER="12345678-9abc-4def-b123-123456789abe"
NAME=pg.PLUGIN+"-abcde"
NVIDIA=hashlib.sha256(b"synthetic").hexdigest()
SOURCE=prep.pinned("k3s-toml",prep.SOURCE)
TARGET=prep.template(SOURCE)


def api():
    cls,ds=prep.resources()
    ds["metadata"]["uid"]=OWNER
    own=dict(controller=True,kind="DaemonSet",name=pg.PLUGIN,uid=OWNER)
    pod=dict(apiVersion="v1",kind="Pod",spec=copy.deepcopy(ds["spec"]["template"]["spec"]),
             metadata=dict(name=NAME,uid=UID,namespace="kube-system",ownerReferences=[own]))
    pod["spec"]["nodeName"]="test-node"
    return ds,pod


def pin(ds,pod):
    return prep.bind(ds,pod,"test-node",BOOT,NVIDIA,100)


def oci():
    ds,pod=api()
    config=prep.parse(prep.pinned("plugin-ref.json",prep.REF))["data"]
    container=pod["spec"]["containers"][0]
    env=dict(item.split("=",1) for item in config["Env"])
    env.update({e["name"]:e["value"] for e in container["env"]})
    env["HOSTNAME"]=NAME
    a={"sandbox-uid":UID,"sandbox-namespace":"kube-system","sandbox-name":NAME,
       "container-type":"container","container-name":pg.PLUGIN,"image-name":container["image"]}
    return dict(annotations={pg.CRI+k:v for k,v in a.items()},
                process=dict(args=config["Entrypoint"],cwd=config["WorkingDir"],user=dict(uid=0,gid=0),
                             env=[k+"="+v for k,v in env.items()],
                             noNewPrivileges=True,capabilities={"effective":[]}),
                mounts=[dict(destination=pg.SOCKET_DIR,source=pg.SOCKET_DIR,type="bind")])


class Review(unittest.TestCase):
    def test_exact_native_and_stage(self):
        self.assertEqual(prep.sha(SOURCE),prep.SOURCE)
        for k,v in prep.outputs().items():
            self.assertEqual(v,(prep.HERE/k).read_bytes())
        self.assertEqual(prep.outputs(),prep.outputs())

    def test_only_two_differences(self):
        before=tomllib.loads(SOURCE.decode())
        after=tomllib.loads(TARGET.decode())
        rt=prep.handlers(after)
        self.assertEqual(rt.pop(pg.HANDLER)["options"]["BinaryName"],prep.PLUGIN_GATE)
        self.assertEqual(rt["nvidia"]["options"]["BinaryName"],prep.APP)
        rt["nvidia"]["options"]["BinaryName"]="/usr/bin/nvidia-container-runtime"
        self.assertEqual(before,after)
        self.assertNotIn(b"/usr/bin/nvidia-container-runtime",TARGET)

    def test_imports_fail_closed(self):
        with self.assertRaises(ValueError):prep.check_effective(TARGET,["other.toml"],TARGET)
        with self.assertRaises(ValueError):prep.template(SOURCE.replace(b"config-v3.toml.d",b"custom"))
        self.assertFalse(prep.check_effective(TARGET,[],TARGET)["may_start"])

    def test_effective_drift(self):
        for old,new in ((b"runhcs-wcow-process",b"alias"),(prep.PLUGIN_GATE.encode(),b"/other"),
                (prep.APP.encode(),b"/other"),(b"/k3s/data/cni",b"/elsewhere"),
                (b"SystemdCgroup = true",b"SystemdCgroup = false")):
            with self.assertRaises(ValueError):prep.check_effective(TARGET,[],TARGET.replace(old,new))

    def test_original_plugin_preserved_except_runtime(self):
        cls,ds=prep.resources()
        self.assertEqual(cls["handler"],pg.HANDLER)
        spec=ds["spec"]["template"]["spec"]
        self.assertEqual(spec["runtimeClassName"],pg.HANDLER)
        spec["runtimeClassName"]="nvidia"
        self.assertEqual(ds,json.loads(prep.pinned("plugin-bootstrap.json",prep.DS)))

    def test_fresh_binding_only(self):
        ds,p=api()
        self.assertEqual(pin(ds,p)["uid"],UID)
        for key in ("owner","role","uid","node","sidecar","image","mount","command","privilege"):
            ds,p=api()
            spec=p["spec"]
            c=spec["containers"][0]
            if key=="owner": p["metadata"]["ownerReferences"][0]["uid"]=BOOT
            if key=="role": spec["runtimeClassName"]="nvidia"
            if key=="uid": p["metadata"]["uid"]=""
            if key=="node": spec["nodeName"]="different"
            if key=="sidecar":spec["containers"].append(c)
            if key=="image":c["image"]="other"
            if key=="mount":spec["volumes"][0]["hostPath"]["path"]="/"
            if key=="command":c["command"]=["other"]
            if key=="privilege":c["securityContext"]["privileged"]=True
            with self.assertRaises(ValueError):pin(ds,p)

    def test_actual_image_configuration_and_pod_overrides(self):
        pg.approve_create(oci(),pin(*api()),90,BOOT)
        self.assertEqual(oci()["process"]["args"],["nvidia-device-plugin"])
        for expected in ("LD_LIBRARY_PATH=/lib/distroless/","NVIDIA_DISABLE_REQUIRE=false",
                         "NVIDIA_DRIVER_CAPABILITIES=utility"):
            self.assertIn(expected,oci()["process"]["env"])

    def test_env_rejection(self):
        for key,val in (("LD_LIBRARY_PATH","/tmp"),("LD_PRELOAD","/other"),("NVIDIA_DISABLE_REQUIRE","true"),
                        ("NVIDIA_DRIVER_CAPABILITIES","compute,utility"),("PATH","/tmp"),("NVIDIA_X","bad")):
            s=oci()
            env=s["process"]["env"]
            s["process"]["env"]=[v for v in env if not v.startswith(key+"=")]+[key+"="+val]
            with self.assertRaises(ValueError):pg.approve_create(s,pin(*api()),90,BOOT)

    def test_wrong_oci_identity(self):
        for key,new in [("sandbox-uid",BOOT),("sandbox-name","vllm"),("sandbox-namespace","h0"),
                        ("container-name","vllm"),("image-name","other"),("container-type","unexpected")]:
            data=oci()
            data["annotations"][pg.CRI+key]=new
            with self.assertRaises(ValueError):pg.approve_create(data,pin(*api()),99,BOOT)

    def test_guard_lifecycle(self):
        for now,boot in ((100,BOOT),(99,UID)):
            with self.assertRaises(ValueError):pg.approve_create(oci(),pin(*api()),now,boot)
        for args in (["run",CID],["restore",CID],["exec",CID],["create","--bundle","/other",CID]):
            with self.assertRaises(ValueError):pg.bundle(args,BASE,BASE+"/"+CID)

    def test_sandbox(self):
        s=oci()
        s["annotations"][pg.CRI+"container-type"]="sandbox"
        with self.assertRaises(ValueError):pg.approve_create(s,pin(*api()),90,BOOT)
        s["process"]=dict(args=["/pause"])
        pg.approve_create(s,pin(*api()),90,BOOT)

    def test_mock_runtime_delegation(self):
        data=oci()
        args=["create","--bundle",BASE+"/"+CID,CID]
        for matched in (True,False):
            if not matched:data["annotations"][pg.CRI+"sandbox-uid"]=OWNER
            with patch.object(pg,"trusted",side_effect=[prep.wire(pin(*api())),b"synthetic",prep.wire(data)]), \
                 patch.object(pg,"verify_host_config") as checked,patch.object(pg.Path,"read_text",return_value=BOOT), \
                 patch.object(pg.time,"time",return_value=80),patch.object(pg.os,"execv") as runner:
                if matched:
                    pg.execute(args)
                    runner.assert_called_once_with(str(pg.NVIDIA),[str(pg.NVIDIA),*args])
                else:
                    with self.assertRaises(ValueError):pg.execute(args)
                    runner.assert_not_called()
                checked.assert_called_once()

    def test_cli_private_binding_review(self):
        import subprocess
        import tempfile
        import sys
        ds,pod=api()
        with tempfile.TemporaryDirectory(dir=prep.HERE) as d:
            root=Path(d)
            for k,v in (("ds",ds),("pending",pod),("imports",[])):
                (root/k).write_bytes(prep.wire(v))
            target=prep.HERE/"config-v3.toml.tmpl.review"
            cmd=[sys.executable,"-I","-B",str(prep.HERE/"check_binding.py"),"--rendered",str(target),
                 "--effective",str(target),"--import-list",str(root/"imports"),"--daemon",str(root/"ds"),
                 "--pending-pod",str(root/"pending"),"--node","test-node","--boot",BOOT,"--nvidia-sha256",
                 NVIDIA,"--deadline","100"]
            result=json.loads(subprocess.run(cmd,capture_output=True,check=True).stdout)
            self.assertFalse(result["may_start"])
            self.assertEqual(result["binding_candidate"],pin(ds,pod))
            (root/"imports").write_bytes(prep.wire(["foreign.toml"]))
            self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,2)

    def test_real_r5_guard(self):
        data=Path(os.environ["R5_RUNTIME_PATH"]).read_bytes()
        r=h0_entry.load_runtime(data,BASE)
        self.assertEqual(r.BUNDLES.as_posix(),BASE)
        s=oci()
        with self.assertRaises(ValueError):r.add_hook(s,"h0")
        s["annotations"][pg.CRI+"sandbox-namespace"]="h0"
        s["annotations"][pg.CRI+"container-name"]="vllm"
        self.assertTrue(r.add_hook(s,"h0"))
        self.assertEqual(Path(s["hooks"]["createRuntime"][0]["path"]).as_posix(),"/opt/runtimeguard/h100/startup.py")
        with self.assertRaises(ValueError):h0_entry.load_runtime(data+b" ",BASE)
        with self.assertRaises(ValueError):h0_entry.load_runtime(data,"/tmp")


if __name__=="__main__":
    unittest.main()
