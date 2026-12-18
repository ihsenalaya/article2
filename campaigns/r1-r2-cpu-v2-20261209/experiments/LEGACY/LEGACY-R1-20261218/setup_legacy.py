"""Enroll the existing LEGACY worker under an exclusive reservation and restore them.

Public outputs contain hashes, public key references, boot IDs and workload
controller identities. Original templates stay inside the private reservation.
"""
import copy
import hashlib
import json
import re
import secrets
import time
from pathlib import Path

from transport import ssh, kub, send, LAB, BUILD, HERE

A, B = "runtimeguard-worker-a", "runtimeguard-worker-b"
DS = "runtime-guard-agent-system"
OP = "runtime-guard-operator-system"
MANAGER = "deployment/runtime-guard-operator-controller-manager"
IDENTITY = "/var/lib/runtimeguard/t-node-v1"
RC = "rgstartup"
ROOT = "/opt/rg-s"
SOCK = "/run/rg-s"
HOOK = LAB / "s-r2-offline-20261216/all/bin/revision-hook"
HOOK_SHA = "0ab4cdc983c75cb603142672616d29b97fc3283d6a1d62e5d9798688e25b85aa"
BASE = json.loads((HERE / "images.json").read_bytes())
PINS = json.loads((HERE / "pins.json").read_bytes())
AGENT=BASE["agent"]
FLAGS=["--lsm-path=/dev/null","--poll-interval=5s","--evidence-interval=30s","--watch-revocation=false","--worker-trust-validation=true"]
CORE = {"lsm_exec", "lsm_file_open", "lsm_connect"}
EXTENDED = CORE | {"lsm_file_perm", "lsm_sock_send", "lsm_sock_recv"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def save(path, data):
    tmp = path.with_suffix(".writing")
    tmp.write_bytes(encode(data) + b"\n")
    tmp.replace(path)


def log(path, **data):
    with path.open("ab") as stream:
        stream.write(encode(dict(utc_ns=time.time_ns(), **data)) + b"\n")


def wait(check, why, seconds=100):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(2)
    raise TimeoutError(why)


def scope(workers):
    require(tuple(workers) in ((A,), (A, B)), "unexpected worker list")


def node(host, n=None):
    raw = json.loads(kub("get node " + host + " -ojson"))
    status = raw["status"]
    if not any(x["type"] == "Ready" and x["status"] == "True" for x in status["conditions"]):
        return None
    pods = int(status["allocatable"]["pods"])
    if n is not None and (pods != n or int(status["capacity"]["pods"]) != n):
        return None
    return dict(uid=raw["metadata"]["uid"], pods=pods,
                cpu=int(status["capacity"]["cpu"]), podCIDR=raw["spec"].get("podCIDR"),
                kubelet=status["nodeInfo"]["kubeletVersion"],
                kernel=status["nodeInfo"]["kernelVersion"],
                runtime=status["nodeInfo"]["containerRuntimeVersion"],
                boot=status["nodeInfo"]["bootID"])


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


def read_template(host):
    ns, target = get_resource(host)
    obj = json.loads(kub(f"-n {ns} get {target} -ojson"))
    return obj["metadata"]["uid"], obj["spec"]["template"]["spec"]


def retarget(host, old):
    require(host==A,"wrong target")
    new=copy.deepcopy(old)
    c=new["containers"][0]
    require(c["image"]==AGENT,"wrong baseline")
    c["args"]=FLAGS.copy()
    return new

def switch(host, snapshot, restore=False):
    ns, target = get_resource(host)
    uid, live = read_template(host)
    old = snapshot["template"]
    new = retarget(host, old)
    require(uid == snapshot["uid"] and live in (old, new), "unexpected concurrent template change")
    desired = old if restore else new
    if live != desired:
        patch = [dict(op="test", path="/metadata/uid", value=uid),
                 dict(op="test", path="/spec/template/spec", value=live),
                 dict(op="replace", path="/spec/template/spec", value=desired)]
        kub(f"-n {ns} patch {target} --type=json --patch-file=/dev/stdin", body=encode(patch))
    kub(f"-n {ns} rollout status {target} --timeout=95s", timeout=110)
    require(read_template(host) == (uid, desired), "template verification failed")
    return dict(uid=uid, sha256=sha(encode(desired)), original=sha(encode(old)))


def agent(host, expected=AGENT):
    pods = json.loads(kub(f"-n {DS} get pods --field-selector spec.nodeName={host} -ojson"))["items"]
    matches = [p for p in pods if p["metadata"]["name"].startswith("runtime-guard-agent-" + host[-1] + "-")
               and not p["metadata"].get("deletionTimestamp")]
    if len(matches) != 1:
        return None
    pod = matches[0]
    cs = pod["status"].get("containerStatuses", [])
    if not cs or not cs[0]["ready"] or cs[0].get("imageID") != expected:
        return None
    c = cs[0]
    return dict(uid=pod["metadata"]["uid"], pod=pod["metadata"]["name"], image=c["imageID"],
                container=c["containerID"], restarts=c["restartCount"], ready=True)


def manager():
    lease = json.loads(kub(f"-n {OP} get lease a63b8c7f.imperium.io -ojson"))
    leader = lease["spec"].get("holderIdentity", "").split("_")[0]
    for p in json.loads(kub(f"-n {OP} get pods -ojson"))["items"]:
        if p["metadata"]["name"] != leader or p["metadata"].get("deletionTimestamp"):
            continue
        cs = p["status"].get("containerStatuses", [])
        if (cs and cs[0]["ready"] and cs[0]["imageID"] == BASE["manager"]
                and b"Starting workers" in kub(f"-n {OP} logs {leader} --tail=-1")):
            return dict(uid=p["metadata"]["uid"], pod=leader, image=cs[0]["imageID"])
    return None


def hooks(host, extended):
    def bpf(args):
        return json.loads(ssh(host, "sudo -n /usr/sbin/bpftool -j " + args))

    live = {x["prog_id"] for x in bpf("link show") if x.get("attach_type") == "lsm_mac"}
    progs = [x for x in bpf("prog show") if x["id"] in live and x.get("name") in EXTENDED]
    wanted = EXTENDED if extended else CORE
    if len(progs) != len(wanted) or {x["name"] for x in progs} != wanted:
        return None
    linked = {i for x in progs for i in x["map_ids"]}
    maps = {m["name"]: m for m in bpf("map show") if m["id"] in linked}
    if not {"exec_rules", "file_rules", "net_rules", "cgroup_configs", "events", "event_counters"} <= set(maps):
        return None
    for name in ("exec_rules", "file_rules", "net_rules"):
        if bpf("map dump id " + str(maps[name]["id"])):
            return None
    return dict(hooks={x["name"]: x["id"] for x in progs},
                maps={k: dict(id=m["id"], capacity=m["max_entries"]) for k, m in maps.items()})


def baseline(host):
    """Recheck the agent and its maps together after an asynchronous VM boot."""
    snapshot = agent(host, BASE["agent"])
    if not snapshot:
        return None
    observed = hooks(host, False)
    if observed and agent(host, BASE["agent"]) == snapshot:
        return dict(original_agent=snapshot, original_maps=observed)
    return None



import profile_check
BIN='/var/tmp/rg-legacy/bin'
WORK='sudo -n python3 -Bu '+BIN+'/worker.py '

def audit():
    p=agent(A)
    if not p:return
    got=json.loads(ssh(A,"sudo -n /usr/sbin/bpftool -j prog show"))
    required={'trace_execve','trace_open','trace_openat','trace_connect'}
    live={r['name']:r['id'] for r in got if r.get('name') in required and r['type']=='tracepoint'}
    if set(live)!=required:return
    logs=kub('-n '+DS+' logs '+p['pod']+' --tail=-1')
    if not any(b'determined enforcement mode' in l and b'mode=audit' in l for l in logs.splitlines()):return
    uid,t=read_template(A)
    require(t['containers'][0]['args']==FLAGS,'audit selection')
    return dict(agent=p,tracepoints=live,flags=FLAGS,template_sha256=sha(encode(t)))

def configured():
    return ssh(A,'for s in init.scope system.slice user.slice kubepods.slice azure.slice; do cat /sys/fs/cgroup/$s/cpuset.cpus; done').decode().splitlines()

def mask(requested):
    assert requested in ('0-7','0-1')
    code="for s in init.scope system.slice user.slice kubepods.slice azure.slice; do echo "+requested+" > /sys/fs/cgroup/$s/cpuset.cpus || exit 1; done"
    ssh(A,"sudo -n sh -c '"+code+"'")
    got=ssh(A,'for s in init.scope system.slice user.slice kubepods.slice azure.slice; do cat /sys/fs/cgroup/$s/cpuset.cpus.effective; done').decode().splitlines()
    require(got==[requested]*5 and configured()==[requested]*5,'effective cpuset')
    return got

def setup(private,out,session):
    idle([A])
    n=node(A,110)
    require(n and n['cpu']==8,'expected D8 and 110 slots')
    before=wait(lambda:baseline(A),'baseline not ready',265)
    leader=wait(manager,'manager not ready',125)
    uid,t=read_template(A)
    require(t['containers'][0]['image']==AGENT,'agent build')
    save(private/'prior.json',dict(uid=uid,template=t))
    photo=json.loads(ssh(A,WORK+'photo '+session+' baseline 0'))
    profile_check.snapshot(photo,dict(session=session,boot_id=n['boot']),None,'baseline',0)
    save(out/'baseline.json',photo)
    save(out/'pre-audit.json',dict(leader=leader,worker=n,**before))
    initial=configured()
    require(initial in (['']*5,['0-7']*5),'initial cpu configuration')
    save(private/'configured.json',dict(configured=initial,node=A,boot=n['boot']))
    (private/'instrument').touch()
    patch=switch(A,dict(uid=uid,template=t))
    inspected=wait(audit,'audit startup',130)
    (private/'restricted').touch()
    masks=mask('0-1')
    save(out/'setup.json',dict(session=session,node=n,leader=leader,patch=patch,masks=masks,prior_masks=initial,**inspected))
    save(private/'seq.json',1)

def restore(private,out,session):
    steps={}
    failures={}
    if (private/'restricted').exists():
        try:
            prior=json.loads((private/'configured.json').read_bytes())
            steps['prior_masks']=prior
            steps['mask']=mask('0-7')
        except Exception as exc:
            failures['mask']=type(exc).__name__
    if (private/'instrument').exists():
        try:
            snap=json.loads((private/'prior.json').read_bytes())
            steps['original_template']=switch(A,snap,True)
            steps['baseline']=wait(lambda:baseline(A),'base agent restoration',265)
            steps['worker']=node(A,110)
            require(steps['worker']['cpu']==8 and steps['original_template']['sha256']==steps['original_template']['original'],'restore')
        except Exception as exc:
            failures['template']=type(exc).__name__
    if (private/'restricted').exists():
        try:
            if 'mask' in failures:
                steps['mask']=mask('0-7')
                del failures['mask']
            steps['configured']=configured()
            require(steps['configured']==['0-7']*5 and steps['worker']['boot']==prior['boot'],'masked state')
            seq=json.loads((private/'seq.json').read_bytes()) if (private/'seq.json').exists() else 1
            photo=json.loads(ssh(A,WORK+'photo '+session+' restored '+str(seq)))
            save(out/'restored-profile.json',photo)
            profile_check.snapshot(photo,dict(session=session,boot_id=steps['worker']['boot']),None,'restored',seq)
        except Exception as exc:
            failures['profile']=type(exc).__name__
    if failures:steps['failures']=failures
    save(out/'restored.json',steps)
    require(not failures,'restoration check '+str(failures))

