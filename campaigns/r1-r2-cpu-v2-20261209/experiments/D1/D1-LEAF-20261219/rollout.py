"""Reversible D1 report-only image rollout. Reuse E9 worker-local OCI admission."""
import copy
import hashlib
import json
import os
import time
from pathlib import Path
from transport import ssh, kub, HERE, A, B

DS = "runtime-guard-agent-system"
OP = "runtime-guard-operator-system"
MANAGER = "deployment/runtime-guard-operator-controller-manager"
BASE = json.loads((HERE / "images.json").read_bytes())
OCI = json.loads((HERE / "oci.json").read_bytes())["revision"]
AGENT = "localhost/runtimeguard-d1-agent@" + OCI["digest"]
FLAG = "--workload-evidence"
ROLES = ("manager", A, B)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def wait(check, why, seconds=100):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(2)
    raise TimeoutError(why)


def idle(workers):
    require(not kub("get runtimesecuritypolicies -A -o name").strip(), "policies active")
    ns = json.loads(kub("get ns -o json"))["items"]
    require(not any(x["metadata"]["name"].startswith("run-rgs-") for x in ns), "lab namespace present")
    pods = json.loads(kub("get pods -A -ojson"))["items"]
    for pod in pods:
        if pod["spec"].get("nodeName") in workers:
            require(pod["metadata"]["namespace"] in (DS, "kube-system", "calico-system", "tigera-operator"),
                    "other workload on measured worker")


def get_resource(host):
    return (DS, "daemonset/runtime-guard-agent-" + host[-1]) if host != "manager" else (OP, MANAGER)


def load_agent(host):
    ctr = "sudo -n ctr -n k8s.io images"

    def refs():
        lines = ssh(host, ctr + " ls").decode().splitlines()[1:]
        return {parts[0]: parts[2] for parts in map(str.split, lines) if len(parts) >= 3}

    existing = refs()
    require(existing.get(OCI["tag"], OCI["digest"]) == OCI["digest"], "agent tag collision")
    if existing.get(AGENT) != OCI["digest"]:
        raw = Path(os.environ["D1_PACKAGE"]).read_bytes()
        require(sha(raw) == OCI["archive_sha256"], "agent OCI digest")
        ssh(host, ctr + " import --platform linux/amd64 --digests -", body=raw, timeout=240)
        imported = refs()
        require(imported.get(OCI["tag"]) == OCI["digest"], "agent manifest digest")
        if AGENT not in imported:
            ssh(host, ctr + " tag " + OCI["tag"] + " " + AGENT)
    images = json.loads(ssh(host, "sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json"))
    digests = {s for i in images["images"] for s in (i.get("repoDigests") or [])}
    require({AGENT, BASE["busybox"]} <= digests, "agent or BusyBox not in local image store")
    return dict(image=AGENT, busybox=BASE["busybox"], initial_refs=[r for r in (AGENT, OCI["tag"]) if r in existing])


def read(host):
    require(host in ROLES, "unexpected role")
    ns, target = get_resource(host)
    obj = json.loads(kub(f"-n {ns} get {target} -ojson"))
    return obj["metadata"]["uid"], obj["metadata"]["resourceVersion"], obj["spec"]["template"]["spec"]


def changes(host, spec):
    manager = host == "manager"
    require(host in ROLES and len(spec["containers"])==1, "unexpected template")
    c = spec["containers"][0]
    require(c["image"]==BASE["manager" if manager else "agent"], "baseline image")
    i, = [i for i,v in enumerate(c["env"]) if v["name"]=="AGENT_IMAGE_DIGEST"]
    before=c["env"][i]["value"]
    require(before==BASE["agent"], "unexpected baseline digest")
    edits=[(f"env/{i}/value",before,AGENT)]
    if not manager:
        require(spec["nodeSelector"]["kubernetes.io/hostname"]==host, "wrong worker")
        require(c["name"]=="agent" and not any(s.startswith(FLAG) for s in c.get("args",[])),
                "unexpected agent options")
        edits.append(("image",BASE["agent"],AGENT))
        # Append to the existing argument list without recording its contents.
        if "args" in c:
            edits.append(("args/-",None,FLAG))
        else:
            edits.append(("args",None,[FLAG]))
    return edits


def updated(spec, edits):
    draft=copy.deepcopy(spec)
    c=draft["containers"][0]
    for path,before,after in edits:
        if path.startswith("env/"):
            c["env"][int(path.split("/")[1])]["value"]=after
        elif path=="args/-":
            c["args"].append(after)
        else:
            c[path]=after
    return draft


def plan(host,uid,spec):
    edits=changes(host,spec)
    return dict(uid=uid,original=sha(encode(spec)),revised=sha(encode(updated(spec,edits))),
                edits=edits)


def patch_ops(uid,rv,spec,saved,restore):
    desired=saved["original" if restore else "revised"]
    current=sha(encode(spec))
    require(uid==saved["uid"] and current in (saved["original"],saved["revised"]),
            "unrelated template change")
    if current==desired:
        return []
    ops=[dict(op="test",path="/metadata/uid",value=uid),
         dict(op="test",path="/metadata/resourceVersion",value=rv)]
    for key,before,after in saved["edits"]:
        path="/spec/template/spec/containers/0/"+key
        if before is None:
            if restore:
                if key=="args/-":
                    path=path[:-1]+str(len(spec["containers"][0]["args"])-1)
                ops.extend([dict(op="test",path=path,value=after),dict(op="remove",path=path)])
            else:
                ops.append(dict(op="add",path=path,value=after))
        else:
            ops.extend([dict(op="test",path=path,value=after if restore else before),
                        dict(op="replace",path=path,value=before if restore else after)])
    return ops


def switch(host,saved,restore=False):
    ns,target=get_resource(host)
    uid,rv,spec=read(host)
    ops=patch_ops(uid,rv,spec,saved,restore)
    if ops:
        kub(f"-n {ns} patch {target} --type=json --patch-file=/dev/stdin",body=encode(ops))
    kub(f"-n {ns} rollout status {target} --timeout=120s",timeout=140)
    found,_,actual=read(host)
    digest=sha(encode(actual))
    require(found==uid and digest==saved["original" if restore else "revised"],"template mismatch")
    return dict(uid=uid,sha256=digest,original=saved["original"],utc=time.time())


def install(private,out,save,beat):
    from concurrent.futures import ThreadPoolExecutor
    idle([A,B])
    saved={}
    for role in ROLES:
        uid,_,spec=read(role)
        saved[role]=plan(role,uid,spec)
    require(sha(Path(os.environ["D1_PACKAGE"]).read_bytes())==OCI["archive_sha256"],"wrong archive")
    beat("uploading verified OCI archive to worker caches")
    with ThreadPoolExecutor(2) as pool:
        imgs=dict(zip([A,B],pool.map(load_agent,[A,B])))
    save(out/"cache.json",imgs)
    idle([A,B])
    save(private/"templates.json",saved)
    for role in ROLES:
        beat("selecting workload reporting on "+role)
        save(out/("switch-"+role+".json"),switch(role,saved[role]))


def restore(private,beat):
    if not (private/"templates.json").exists():
        return {}
    saved=json.loads((private/"templates.json").read_bytes())
    idle([A,B])
    results={}
    for role in reversed(ROLES):
        for retry in range(3):
            try:
                beat("restoring original template on "+role)
                results[role]=switch(role,saved[role],True)
                break
            except Exception:
                if retry==2:
                    raise
                time.sleep(5)
    idle([A,B])
    return results
