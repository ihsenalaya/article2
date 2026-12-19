"""Ordinary deployment of named, unprivileged sleep containers from the private pilot."""
import json
import time
import concurrent.futures as cf
import secrets
import re
import hashlib
from pathlib import Path
from transport import A,B,CP,PILOT,ssh,kub,LAB,HERE
import design as d
from design import need, digest, encode, D, P, T, OBS
import decisions

IMAGES = json.loads((HERE / "images.json").read_bytes())
BASE = "/var/tmp/rg-e4id"
AGENT_NS = "runtime-guard-agent-system"
OP = "runtime-guard-operator-system"
KUB_GET = "get "
META = ("name","namespace","uid","resourceVersion","generation","creationTimestamp","deletionTimestamp")


def wait(fn, seconds, pause=2):
    stop = time.monotonic()+seconds
    while True:
        try:
            value = fn()
            if value:
                return value
        except (RuntimeError, OSError):
            if time.monotonic() >= stop:
                raise
        if time.monotonic() >= stop:
            raise TimeoutError(fn.__name__)
        time.sleep(pause)


def host(n):
    def info():
        fields = ssh(n,"hostname; uname -r; nproc; cat /proc/sys/kernel/random/boot_id; timedatectl show -p NTPSynchronized --value; df -B1 --output=avail /var/tmp | tail -1",timeout=16).decode().splitlines()
        if fields[4] != 'yes':
            return
        need(n==fields[0] and int(fields[2])==(8 if n in (A,B) else 4) and int(fields[5])>2**30, "host identity")
        return dict(node=n,kernel=fields[1],cpu=int(fields[2]),boot=fields[3],synchronized=True)
    return wait(info,260,4)


def api(command,body=None):
    raw = kub(command+" -ojson", None if body is None else encode(body),timeout=130)
    return json.loads(raw) if raw.strip() else None


def items(kind, ns):
    return api("get "+kind+" -n "+ns)["items"]


def ready(hosts):
    workers = [n for n in (A,B) if n in hosts]
    versions = {}
    for raw in api("get nodes")["items"]:
        n, status = raw["metadata"]["name"], raw["status"]
        if any(c["type"]=="Ready" and c["status"]=="True" for c in status["conditions"]):
            versions[n] = {k:status["nodeInfo"][k] for k in ("kernelVersion","bootID","kubeletVersion","containerRuntimeVersion")}
    if set(versions) != set(workers+[CP]) or any(hosts[n]["boot"]!=v["bootID"] for n,v in versions.items()):
        return
    agents = {}
    for pod in api("get pods -A")["items"]:
        n = pod["spec"].get("nodeName")
        ns = pod["metadata"]["namespace"]
        if n not in workers:
            continue
        need(ns in (AGENT_NS,"kube-system","calico-system","tigera-operator"),"other workload")
        if ns == AGENT_NS and not pod["metadata"].get("deletionTimestamp"):
            st = pod["status"].get("containerStatuses",[])
            if not st or not st[0]["ready"]:
                return
            c=st[0]
            need(c["imageID"]==IMAGES["agent"] and n not in agents,"baseline agent identity")
            agents[n] = dict(uid=pod["metadata"]["uid"], image=c["imageID"],restarts=c["restartCount"],cid=c["containerID"])
    if sorted(agents)!=sorted(workers):
        return
    leader = api("get lease a63b8c7f.imperium.io -n "+OP)["spec"].get("holderIdentity","").split("_")[0]
    managers = [p for p in items("pods",OP) if p["metadata"]["name"]==leader and not p["metadata"].get("deletionTimestamp")]
    if len(managers)!=1:
        return
    cs = managers[0]["status"].get("containerStatuses",[])
    if not cs or not cs[0]["ready"]:
        return
    need(cs[0]["imageID"] == IMAGES["manager"], "manager image")
    need(not kub("get runtimesecuritypolicies -A -oname").strip(), "occupied")
    need(not any(n["metadata"]["name"].startswith("run-rgs-") for n in api("get namespace")["items"]), "experiment in progress")
    return dict(agents=agents, versions=versions, manager=cs[0]["imageID"])


def minimal(o, kind):
    m=o["metadata"]
    result = dict(metadata={k:m[k] for k in META if k in m})
    if kind=="pods":
        result["spec"]={k:o["spec"][k] for k in ("nodeName","nodeSelector","restartPolicy","automountServiceAccountToken","containers","ephemeralContainers") if k in o["spec"]}
        s=o.get("status",{})
        result["status"]={k:s[k] for k in ("phase","startTime","qosClass","containerStatuses","ephemeralContainerStatuses") if k in s}
    else:
        result.update(spec=o["spec"], status=o.get("status",{}))
    return result


def view(kind, req):
    ns=req["namespace"]
    objects=items(kind, OBS if kind==T else ns)
    if kind==T:
        objects=[x for x in objects if x["spec"].get("targetRef",{}).get("namespace")==ns]
    data={}
    for x in objects:
        resource=x["metadata"]["name"]
        name=resource if kind=="pods" else x["spec"]["targetRef"]["name"]
        need(name in req["names"] and name not in data, "unowned object")
        if kind!="pods":
            names={d.placement(req,name,s) for s in ("first","second")}
            need(resource in names and x["spec"]["targetRef"]==dict(namespace=ns,name=name),"resource scope")
            if kind==T:
                need(x["spec"]["policyRef"]==dict(namespace=ns,name=resource),"report ownership")
        data[name]=minimal(x,kind)
    return data


def create(resources):
    raw=kub("create -f - -ojson",encode(dict(kind="List",apiVersion="v1",items=resources)),timeout=135)
    return d.decode_created(raw,[r["metadata"]["name"] for r in resources])


def create_pods(req,node):
    result=create([d.pod(req,name,node) for name in req["names"]])
    seen={x["metadata"]["name"]:minimal(x,"pods") for x in result}
    need(set(seen)==set(req["names"]), "created Pod roster")
    return seen


def issue(req,node,created,private,side):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ns=req["namespace"]
    need(not view(D,req) and not view(P,req), "fresh placement required")
    current=view("pods",req)
    need(set(current)==set(created) and all(current[k]["metadata"]["uid"]==x["metadata"]["uid"] and
         current[k]["spec"]["nodeName"]==node for k,x in created.items()), "placement")
    decisions_by_name={k:decisions.issue(ns,k,v["metadata"]["uid"],node,LAB/"scheduler.keys.json",
                                        placement=d.placement(req,k,side))
                       for k,v in created.items()}
    vault=AESGCM((private/"archive.key").read_bytes())
    nonce=secrets.token_bytes(12)
    cipher=nonce+vault.encrypt(nonce,encode(decisions_by_name),ns.encode())
    with (private/(digest(cipher)+".gcm")).open("xb") as f:
        f.write(cipher)
    records=create(list(decisions_by_name.values()))
    def confirm(obj):
        name=obj["spec"]["targetRef"]["name"]
        resource=obj["metadata"]["name"]
        need(name in created and resource==d.placement(req,name,side) and
             obj["spec"]["targetRef"]==dict(namespace=ns,name=name),"target")
        token=decisions_by_name[name]["metadata"]["annotations"][decisions.ANNOTATION]
        need(obj["metadata"]["annotations"][decisions.ANNOTATION]==token,"submitted decision")
        patch={"metadata":{"resourceVersion":obj["metadata"]["resourceVersion"]},"status":{"decision":"allow"}}
        result=api(f"-n {ns} patch {D} {resource} --subresource=status --type=merge --patch-file=/dev/stdin",patch)
        need(result["metadata"]["uid"]==obj["metadata"]["uid"],"decision UID")
        return name,dict(obj=minimal(result,D),sha256=digest(token.encode()),
                         canonical_sha256=digest(encode(json.loads(token))),
                         payload_sha256=digest(encode(json.loads(token)["payload"])),
                         pod_uid=created[name]["metadata"]["uid"],
                         encrypted_archive=digest(cipher))
    with cf.ThreadPoolExecutor(5) as pool:
        return dict(pool.map(confirm, records))


def add_container(req, prior):
    ns=req["namespace"]
    need(req["kind"]=="extra" and set(prior)==set(req["names"]), "extra container roster")
    def attach(name):
        pod=api(f"-n {ns} get pod {name}")
        m=pod["metadata"]
        need(m["uid"]==prior[name]["metadata"]["uid"] and m["namespace"]==ns and m["name"]==name and
             m["labels"].get("batch")==req["id"] and m["labels"].get("study")=="e4-id" and
             not pod["spec"].get("ephemeralContainers") and not m.get("deletionTimestamp") and
             pod["spec"]["automountServiceAccountToken"] is False, "Pod identity")
        # PUT on the Pod's ephemeralcontainers subresource, with its current UID and resourceVersion.
        pod["spec"]["ephemeralContainers"]=[d.container("observer","extra")]
        path=f"/api/v1/namespaces/{ns}/pods/{name}/ephemeralcontainers"
        result=json.loads(kub("replace --raw="+path+" -f -",encode(pod)))
        need(result["metadata"]["uid"]==m["uid"] and result["metadata"]["name"]==name
             and result["metadata"]["namespace"]==ns, "updated Pod identity")
        return name,minimal(result,"pods")
    with cf.ThreadPoolExecutor(5) as pool:
        return dict(pool.map(attach,req["names"]))


def healthy(pods,req,node,second=False):
    if set(pods)!=set(req["names"]):
        return False
    for pod in pods.values():
        st=pod["status"]
        if pod["spec"].get("nodeName")!=node or st.get("phase")!="Running":
            return False
        for key in ["containerStatuses"]+(["ephemeralContainerStatuses"] if second and req["kind"]=="extra" else []):
            cs=st.get(key,[])
            if not (len(cs)==1 and "running" in cs[0]["state"] and cs[0].get("containerID")):
                return False
        if second and req["kind"]=="restart" and st["containerStatuses"][0]["restartCount"]==0:
            return False
    return True


def scopes(node,pods):
    ask=[]
    for name,p in pods.items():
        for key in ("containerStatuses","ephemeralContainerStatuses"):
            for r in p["status"].get(key,[]):
                ask.append(dict(name=name,container=r["name"],uid=p["metadata"]["uid"],cid=r["containerID"]))
    return json.loads(ssh(node,"python3 -IB "+BASE+"/bin/scope_read.py",encode(dict(node=node,items=ask))))


def owned(namespace,session):
    need(re.fullmatch("run-rgs-e4id-[a-f0-9]{12}", namespace),"namespace name")
    obj=api("get namespace "+namespace+" --ignore-not-found")
    if obj:
        need(obj["metadata"]["labels"]["e4id-owner"]==session,"different owner")
    return obj


def clear_objects(req,session,archive):
    ns=req["namespace"]
    if owned(ns,session):
        for kind in (D, "pods", P):
            current=view(kind,req)
            if current:
                archive("retire-"+kind,current)
                kub(f"delete {kind} -n {ns} "+" ".join(v["metadata"]["name"] for v in current.values())+" --ignore-not-found --wait=true --timeout=100s",timeout=125)
    # Report finalization is asynchronous. Require stable absence after retirement.
    empty=0
    for i in range(32):
        reports=view(T,req)
        if reports:
            empty=0
            archive("retire-T",reports)
            kub(f"-n {OBS} delete {T} "+" ".join(v["metadata"]["name"] for v in reports.values())+
                " --ignore-not-found --wait=true --timeout=90s",timeout=110)
        else:
            empty+=1
            if empty>=4:
                break
        time.sleep(1.5)
    need(empty>=4,"reports still present")
    archive("retired-reports",dict(namespace=ns,empty_reads=empty,reads=i+1))
    if owned(ns,session):
        need(not any(view(kind,req) for kind in ("pods",D,P)),"remaining objects")
