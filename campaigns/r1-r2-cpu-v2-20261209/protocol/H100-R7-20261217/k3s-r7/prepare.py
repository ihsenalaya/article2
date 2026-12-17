#!/usr/bin/python3 -I
"""Offline review only. Never apply a manifest or change a service."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import tomllib

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0,str(HERE))
import plugin_gate as pg
from plugin_gate import require, parse

SOURCE = "de4a4afa4ca30e777da8331e8f26bad3616c4fce89cf0c38ea81bf4387c0ce36"
DS = "892fce8295f3a5c7013c85b0e84765e8e5d3ab58cc2f483fbe869e47441b19fa"
REF = "35562c56e8d5270e277612d68d5196caa6d2a789aef7eecf287f37d092c6e740"
RUNTIME = "io.containerd.cri.v1.runtime"
APP = "/opt/runtimeguard/h100/h0_entry.py"
PLUGIN_GATE = "/opt/runtimeguard/h100/plugin_gate.py"
IMPORT = "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/*.toml"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(obj):
    return (json.dumps(obj,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()


def pinned(name,digest):
    p=HERE/name
    require(not p.is_symlink() and p.is_file(),"missing input")
    raw=p.read_bytes()
    require(sha(raw)==digest,"input drift")
    return raw


def handlers(cfg):
    return cfg["plugins"][RUNTIME]["containerd"]["runtimes"]


def template(source):
    require(sha(source)==SOURCE,"unexpected native K3s render")
    cfg=tomllib.loads(source.decode())
    require(cfg["version"]==3 and cfg["imports"]==[IMPORT] and
            cfg["state"]+"/io.containerd.runtime.v2.task/k8s.io"==pg.BUNDLES[0],"version, import or state drift")
    tables=handlers(cfg)
    require(set(tables)=={"nvidia","runc","runhcs-wcow-process"} and
            tables["runhcs-wcow-process"]==dict(runtime_type="io.containerd.runhcs.v1") and
            tables["runc"]==dict(runtime_type="io.containerd.runc.v2",options=dict(SystemdCgroup=True)),
            "unexpected auxiliary handler")
    require(tables["nvidia"]==dict(runtime_type="io.containerd.runc.v2",
            options=dict(SystemdCgroup=True,BinaryName="/usr/bin/nvidia-container-runtime")),
            "native runtime drift")
    tables["nvidia"]["options"]["BinaryName"]=APP
    tables[pg.HANDLER]=dict(runtime_type="io.containerd.runc.v2",
                            options=dict(SystemdCgroup=True,BinaryName=PLUGIN_GATE))
    text=source.decode().replace('/usr/bin/nvidia-container-runtime',APP)
    name=f"plugins.'{RUNTIME}'.containerd.runtimes.'{pg.HANDLER}'"
    text+=f'\n[{name}]\n  runtime_type = "io.containerd.runc.v2"\n\n[{name}.options]\n  BinaryName = "{PLUGIN_GATE}"\n  SystemdCgroup = true\n'
    require("{{" not in text and "}}" not in text and tomllib.loads(text)==cfg,"unexpected template changes")
    return text.encode()


def resources():
    original=parse(pinned("plugin-bootstrap.json",DS))
    ref=parse(pinned("plugin-ref.json",REF))
    require(ref["image"]=="sha256:"+pg.IMAGE_SHA and ref["data"]["Entrypoint"]==[pg.PLUGIN]
            and ref["data"]["WorkingDir"]=="/app" and ref["data"]["User"]=="0:0","wrong OCI image")
    new=copy.deepcopy(original)
    pod=new["spec"]["template"]["spec"]
    require(pod["runtimeClassName"]=="nvidia" and len(pod["containers"])==1
            and pod["containers"][0]["image"]==pg.IMAGE+pg.IMAGE_SHA,"bootstrap drift")
    # Keep the existing DaemonSet name, selector, device socket, image, security and overrides.
    pod["runtimeClassName"]=pg.HANDLER
    cls=dict(apiVersion="node.k8s.io/v1",kind="RuntimeClass",metadata=dict(name=pg.HANDLER),handler=pg.HANDLER)
    return cls,new


def bind(ds,pod,node,boot,nvidia_sha,deadline):
    """Authenticated live API responses are required. No pin can be made from the bootstrap alone."""
    _,target=resources()
    expect=target["spec"]["template"]["spec"]
    for raw,kind,ver in ((ds,"DaemonSet","apps/v1"),(pod,"Pod","v1")):
        m=raw["metadata"]
        require(raw["kind"]==kind and raw["apiVersion"]==ver and m["namespace"]=="kube-system" and
                not m.get("deletionTimestamp") and pg.UID.fullmatch(m["uid"]),"wrong object identity")
    owners=pod["metadata"]["ownerReferences"]
    require(len(owners)==1 and owners[0].get("controller") is True and owners[0]["kind"]=="DaemonSet"
            and ds["metadata"]["name"]==owners[0]["name"]==pg.PLUGIN and
            owners[0]["uid"]==ds["metadata"]["uid"] and node and pod["spec"]["nodeName"]==node,
            "wrong controller or node")
    for spec in (ds["spec"]["template"]["spec"],pod["spec"]):
        require(not any(spec.get(k) for k in ("hostPID","hostNetwork","hostIPC","initContainers",
                "ephemeralContainers","shareProcessNamespace","resourceClaims","securityContext")),"unexpected Pod fields")
        for key in ("runtimeClassName","automountServiceAccountToken","enableServiceLinks","volumes"):
            require(spec[key]==expect[key],"changed plugin spec")
        require(len(spec["containers"])==1,"unexpected sidecar")
        ctr=copy.deepcopy(spec["containers"][0])
        for key,default in (("terminationMessagePath","/dev/termination-log"),("terminationMessagePolicy","File"),
                            ("resources",{})):
            require(ctr.pop(key,default)==default,"unexpected defaults")
        require(ctr==expect["containers"][0],"changed plugin container")
    pin=dict(boot=boot,bundles=pg.BUNDLES[0],nvidia_sha256=nvidia_sha,plugin_sha256=pg.IMAGE_SHA,
             pod=pod["metadata"]["name"],uid=pod["metadata"]["uid"],controller_uid=ds["metadata"]["uid"],
             deadline=deadline)
    pg.validate_pin(pin)
    return pin


def check_effective(rendered,imports,effective):
    """Additional check on a privately collected containerd config dump. No claims of live provenance."""
    require(imports==[] and rendered==template(pinned("k3s-toml",SOURCE)), "unexpected imports or render")
    raw=tomllib.loads(rendered.decode())
    actual=tomllib.loads(effective.decode())
    for key in ("version","root","state"):
        require(actual[key]==raw[key],"effective root drift")
    rt=actual["plugins"][RUNTIME]
    require(rt["containerd"].get("default_runtime_name","runc")=="runc","default drift")
    for k in ("conf_dir","bin_dirs"):
        require(rt["cni"][k]==raw["plugins"][RUNTIME]["cni"][k],"CNI drift")
    expected=handlers(raw)
    observed=handlers(actual)
    require(set(observed)==set(expected),"unexpected alias")
    for name,value in expected.items():
        obs=observed[name]
        require(obs["runtime_type"]==value["runtime_type"] and not obs.get("runtime_path") and
                obs.get("options",{}).get("BinaryName","")==value.get("options",{}).get("BinaryName",""),
                "effective binary drift")
        if name!="runhcs-wcow-process":
            require(obs["options"]["SystemdCgroup"] is True,"cgroup driver drift")
    return {"offline_consistency_only":True,"may_start":False}


def outputs():
    t=template(pinned("k3s-toml",SOURCE))
    cls,ds=resources()
    return {"config-v3.toml.tmpl.review":t,"runtimeclass.json.review":wire(cls),
            "plugin-migrated.json.review":wire(ds),"bundle-root.review":(pg.BUNDLES[0]+"\n").encode(),
            "rendered.sha256.review":(sha(t)+"\n").encode(),
            "plugin-gate.sha256.review":(sha((HERE/"plugin_gate.py").read_bytes())+"\n").encode()}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review",action="store_true",help="emit candidates in this private review directory")
    parser.add_argument("--verify",action="store_true",help="check the archived candidate bytes")
    args=parser.parse_args()
    out=outputs()
    for name,data in out.items():
        path=HERE/name
        if args.review and not path.exists():
            with path.open("xb") as f:
                f.write(data)
        if args.review or args.verify:
            require(not path.is_symlink() and path.read_bytes()==data,"output drift")
    print(json.dumps(dict(source=SOURCE,proposed=sha(out["config-v3.toml.tmpl.review"]),
       native_handler_active_in_historical_record=True,imports_inventory_verified=False,
       activation=False,may_start=False)))


if __name__=="__main__":
    main()
