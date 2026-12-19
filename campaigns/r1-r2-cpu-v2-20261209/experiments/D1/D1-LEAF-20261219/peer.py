"""Temporary pinned Tetragon chart and namespaced observation of a public read."""
import concurrent.futures as cf
import json
import re
import time
import subprocess as sp
from pathlib import Path
import lab
from transport import A,B,CP,kub,ssh,channel,HERE
from design import encode,need,digest,PATH

DOCS=json.loads((HERE/"tetragon.json").read_bytes())
NS="kube-system"
PREFIX="runtimeguard-r1r2-tetragon"
CRDS=("tracingpolicies.cilium.io","tracingpoliciesnamespaced.cilium.io")
CTR="sudo -n ctr -n k8s.io images "
SCOPE="d1-functional-owner"


def refs(host):
    data=ssh(host,CTR+"ls").decode().splitlines()[1:]
    return {f[0]:f[2] for f in map(str.split,data) if len(f)>2}


def ensure_images(node,labels,beat):
    receipts=[]
    for ref in sorted(labels):
        start=refs(node)
        file=ref.split("@")[-1]
        tag="rg-e78/"+ref.split("@")[0].split("/")[-1]+":pinned"
        if ref not in start:
            need(sp.check_output(["docker","image","inspect","--format","{{.Id}}",tag]).decode().strip()==file,
                 "local image pin")
            if tag not in start and "docker.io/"+tag not in start:
                beat("transferring campaign image "+tag+" to "+node)
                ch=channel(node,CTR+"import --platform linux/amd64 --digests -",365)
                try:
                    with sp.Popen(["docker","image","save",tag],stdout=sp.PIPE,stderr=sp.DEVNULL) as p:
                        while block:=p.stdout.read(1024*256):
                            ch.sendall(block)
                        ch.shutdown_write()
                        need(p.wait(55)==0 and ch.recv_exit_status()==0,"image import")
                finally:
                    ch.close()
            staged=refs(node)
            if ref not in staged:
                need(staged.get("docker.io/"+tag)==file,"staged image")
                ssh(node,CTR+"tag docker.io/"+tag+" "+ref)
        need(refs(node).get(ref)==file,"reference digest")
        receipts.append(dict(node=node,image=ref,already_cached=ref in start))
    return receipts


def spec_names():
    return [d["kind"].lower()+"/"+d["metadata"]["name"] for d in DOCS]


def chart(session):
    items=json.loads(encode(DOCS))
    for doc in items:
        need(doc["metadata"]["name"].startswith(PREFIX),"tool scope")
        doc["metadata"].setdefault("labels",{})[SCOPE]=session
    return dict(apiVersion="v1",kind="List",items=items)


def inventory():
    # Use the chart's exact resource names, including cluster-scoped resources.
    with cf.ThreadPoolExecutor(4) as pool:
        def lookup(n):
            doc=lab.api("-n "+NS+" get "+n+" --ignore-not-found")
            if doc:
                m=doc["metadata"]
                return n,dict(uid=m["uid"],owner=m.get("labels",{}).get(SCOPE))
        return dict(x for x in pool.map(lookup,spec_names()) if x)


def crds():
    data=lab.api("get crd "+" ".join(CRDS)+" --ignore-not-found")
    items=[] if not data else data.get("items",[data])
    return {o["metadata"]["name"]:o["metadata"]["uid"] for o in items}


def pods():
    return [x for x in lab.items("pods",NS) if x["metadata"]["name"].startswith(PREFIX+"-")]


def health():
    report={}
    for pod in pods():
        if pod["metadata"].get("deletionTimestamp"):
            return
        cs=pod.get("status",{}).get("containerStatuses",[])
        if not cs or not all(c["ready"] for c in cs):
            return
        for c in cs:
            if c["name"]=="export-stdout":
                continue
            node=pod["spec"]["nodeName"]
            name=c["name"]
            expected={k["image"] for d in DOCS if d["kind"] in ("DaemonSet","Deployment")
                      for k in d["spec"]["template"]["spec"]["containers"] if k["name"]==name}
            need(c["imageID"] in expected or c["imageID"].split("@")[-1] in {v.split("@")[-1] for v in expected},
                 "tool image")
            report[node+"/"+name]=dict(name=pod["metadata"]["name"],uid=pod["metadata"]["uid"],
                                        cid=c["containerID"],image=c["imageID"],restarts=c["restartCount"])
    expected={n+"/"+c for n in (A,B) for c in ("tetragon","tetragon-rthooks")}|{CP+"/"+PREFIX+"-operator"}
    if set(report)==expected:
        return report


def install(out,private,session,save,beat):
    start=out/"peer-initial.json"
    if not start.exists():
        existing=inventory()
        need(not existing and not pods(),"Tetragon resources already present")
        before=crds()
        for name in before:
            need(not kub("get "+name+" -A -oname").strip(),"existing policies")
        save(start,dict(existing=existing,crds=before))
    need(not inventory(),"chart already present")
    cache=[]
    for n in (CP,A,B):
        kind="Deployment" if n==CP else "DaemonSet"
        labels={c["image"] for doc in DOCS if doc["kind"]==kind for c in doc["spec"]["template"]["spec"]["containers"]}
        cache+=ensure_images(n,labels,beat)
    save(out/("cache-"+str(time.time_ns())+".json"),cache)
    (private/"installed").touch()
    objects=chart(session)
    kub("create -f - -oname",encode(objects),timeout=125)
    beat("temporary chart created")
    lab.wait(lambda:set(crds())==set(CRDS),165,4)
    for n in CRDS:
        kub("wait --for=condition=Established crd/"+n+" --timeout=90s",timeout=115)
    ready=lab.wait(health,190,4)
    actual=inventory()
    need(set(actual)==set(spec_names()) and all(o["owner"]==session for o in actual.values()),"tool ownership")
    save(out/("peer-installed-"+str(time.time_ns())+".json"),
         dict(resources=actual,crds=crds(),pods=ready,manifest_sha256=digest(encode(objects))))
    beat("Tetragon 1.7.1 ready on A and B")
    return ready


def restore(out,private,session,save):
    if not (private/"installed").exists():
        return dict(installed=False)
    initial=json.loads((out/"peer-initial.json").read_bytes())
    current=inventory()
    need(all(r["owner"]==session for r in current.values()),"tool ownership on cleanup")
    for crd in crds():
        need(not kub("get "+crd+" -A -oname").strip(),"live policies at closure")
    objects=chart(session)
    objects["items"]=[o for o in reversed(objects["items"]) if o["kind"].lower()+"/"+o["metadata"]["name"] in current]
    if objects["items"]:
        kub("delete --ignore-not-found --cascade=foreground --timeout=160s -f -",encode(objects),timeout=190)
    lab.wait(lambda:not pods(),95)
    present=crds()
    created=set(present)-set(initial["crds"])
    # The operator auto-creates its CRDs only when absent. Never remove a pre-existing definition.
    for name in sorted(created):
        need(name in CRDS and not kub("get "+name+" -A -oname").strip(),"nonempty CRD")
        need(crds().get(name)==present[name],"CRD identity")
        kub("delete crd "+name+" --wait --timeout=100s",timeout=118)
    need(not inventory() and not pods() and initial["crds"]==crds(),"tool restoration")
    (private/"installed").unlink()
    return dict(installed=True,resources_removed=sorted(current),removed_new_crds=sorted(created),
                crds_after=crds(),pods_remaining=0)


def policy(req):
    # Positive telemetry only. No override or blocking action.
    return dict(apiVersion="cilium.io/v1alpha1",kind="TracingPolicyNamespaced",
        metadata=dict(name="d1-"+req["id"],namespace=req["namespace"]),
        spec=dict(podSelector=dict(matchLabels={"study":"d1-functional","batch":req["id"]}),
            lsmhooks=[dict(hook="file_open",args=[dict(index=0,type="file")],
                           selectors=[dict(matchArgs=[dict(index=0,operator="Equal",values=[PATH])],
                                           matchActions=[dict(action="Post")])])]))


def statuses(req,agents):
    spec=policy(req)
    ns=req["namespace"]
    name=spec["metadata"]["name"]
    target=lab.api("get tracingpoliciesnamespaced.cilium.io "+name+" -n "+ns)
    need(subset(spec["spec"],target["spec"]),"policy content")
    def on(node):
        pod=agents[node+"/tetragon"]["name"]
        data=json.loads(kub("-n kube-system exec "+pod+" -c tetragon -- tetra tracingpolicy list -o json"))
        rows=[p for p in (data.get("policies") or []) if p.get("namespace")==ns and p["name"]==name]
        need(len(rows)<=1,"duplicate policy")
        return node,rows[0] if rows else {}
    with cf.ThreadPoolExecutor(2) as pool:
        states=dict(pool.map(on,[A,B]))
    return dict(uid=target["metadata"]["uid"],generation=target["metadata"]["generation"],spec=target["spec"],nodes=states)

def subset(expected,actual):
    if isinstance(expected,dict):
        return isinstance(actual,dict) and all(k in actual and subset(v,actual[k]) for k,v in expected.items())
    if isinstance(expected,list):
        return isinstance(actual,list) and len(expected)==len(actual) and all(subset(x,y) for x,y in zip(expected,actual))
    return actual==expected


def observations(req,node,agents):
    source=agents[node+"/tetragon"]["name"]
    text=kub("-n kube-system logs "+source+" -c export-stdout --since=210s",timeout=75)
    matched=[]
    for line in text.splitlines():
        if ("d1-"+req["id"]).encode() not in line:
            continue
        row=json.loads(line)
        e=row.get("process_lsm",{})
        pod=e.get("process",{}).get("pod",{})
        if e.get("policy_name")!="d1-"+req["id"] or pod.get("namespace")!=req["namespace"]:
            continue
        need(pod.get("name") in req["names"],"unexpected peer record")
        matched.append(row)
    return matched
