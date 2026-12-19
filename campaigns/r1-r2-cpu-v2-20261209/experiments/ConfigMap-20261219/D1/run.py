"""Run via the D1 supervisor only. Fresh test subjects, no application traffic."""
import concurrent.futures as cf
import time,os,json,gzip,re,sys,traceback,secrets,shlex,shutil
from pathlib import Path
import capacity
import lab,design,clocks_legacy,verify,peer,assessment
from design import A,B,D,P,T,need,encode,digest
from transport import HERE,PILOT,CP,kub,ssh,send,close,LAB

action,session=sys.argv[1:]
need(re.fullmatch("[0-9]{8}T[0-9]{6}Z-(solo|split)",session),"session")
private=Path(os.environ["D1_PRIVATE"])
pub=Path(os.environ["D1_PUB"])
need(pub.resolve()==HERE and private.parent.resolve().is_relative_to(pub.resolve()) is False,"isolated paths")
out=pub/"sessions"/session
workers=[A,B] if session.endswith("split") else [A]
roles=[PILOT,CP,*workers]
access=verify.load(private/"lease.json")
need(access["experiment"]=="D1" and set(access["roles"])==set(roles),"reservation")
base=lab.BASE


def beat(message):
    (private/"progress").touch()
    print(time.strftime("%H:%M:%S"),message,flush=True)
    with (out/"progress.jsonl").open("ab") as f:
        f.write(encode(dict(utc=time.time(),message=message))+b"\n")


def save(path,obj):
    data=encode(obj)+b"\n"
    for term in (b"placement-token",b"PRIVATE KEY",b"client-key-data",b"Bearer ",b"PRIVATE_KEY_HEX",b"AGENT_SIGNING_KEY_HEX"):
        need(term not in data,"private artifact")
    if path.suffix==".gz":
        data=gzip.compress(data,compresslevel=5,mtime=0)
    need(not path.exists(),"immutable artifact")
    tmp=path.with_name(path.name+".part")
    with tmp.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def receipt():
    return json.loads((private.parent/"confirmed.jsonl").read_bytes().splitlines()[-1])


def check():
    need(time.time()-receipt()["epoch"]<1700,"publication lag")
    need(shutil.disk_usage(out).free>450*2**20,"disk space")
    need(json.loads((LAB/"rgcc01-local/allocations.jsonl").read_bytes().splitlines()[-1])==access,"changed ledger")
    need(time.time()+450<access["start_cutoff"],"lease limit")
    need((HERE/"roster.csv").read_bytes()==design.plan(),"roster drift")


def current_agents(hosts):
    baseline=lab.ready(hosts)
    if not baseline:
        return
    live={}
    for n,item in baseline['agents'].items():
        raw=ssh(n,"sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock ps -o json")
        found=[c for c in json.loads(raw)["containers"] if "containerd://"+c["id"]==item["cid"] and
               c["state"]=="CONTAINER_RUNNING" and c["metadata"]==dict(name="agent",attempt=item["restarts"])]
        if len(found)!=1:
            return
        live[n]={k:found[0][k] for k in ("id","state","createdAt","metadata")}
    return dict(baseline=baseline,live=live,utc=time.time())


def reference():
    file=out/"admitted.json"
    return verify.load(file if file.exists() else out/"setup.json")["baseline"]


def prior_staging():
    """Finish only the interrupted calibration's file cleanup if needed."""
    old="20261219T111131Z-split"
    source=verify.load(HERE/"interrupted"/old/"setup.json")["sources"]
    script="""import hashlib,json,os,sys
from pathlib import Path
p=Path('/var/tmp/rg-d1fn')
old,expected=json.load(sys.stdin)
def regular(f):
    return not f.is_symlink() and f.is_file() and f.stat().st_uid==os.getuid() and f.stat().st_nlink==1
def directory(d):
    return not d.is_symlink() and d.is_dir() and d.stat().st_uid==os.getuid() and d.resolve()==d
if not p.exists() and not p.is_symlink():
    print(json.dumps({'status':'absent'}))
else:
    b=p/'bin'
    owner=p/'owner'
    assert directory(p) and directory(b) and regular(owner)
    assert set(p.iterdir())=={b,owner} and owner.read_text().strip()==old
    files=list(b.iterdir())
    assert {f.name for f in files}==set(expected)
    assert all(regular(f) and hashlib.sha256(f.read_bytes()).hexdigest()==expected[f.name] for f in files)
    for f in files:
        f.unlink()
    b.rmdir()
    owner.unlink()
    p.rmdir()
    print(json.dumps({'status':'verified and cleared','sha256':expected}))"""
    result={}
    for n in [PILOT,*workers]:
        names=["clocks_legacy.py","probe_private_clocks.py","replay_private_clocks.py"]
        if n in workers:
            names.append("scope_read.py")
        data=encode([old,{k:source[k] for k in names}])
        result[n]=json.loads(ssh(n,"python3 -IBc "+shlex.quote(script),data))
    save(out/"prior-staging.json",dict(previous=old,hosts=result,utc=time.time()))


def prep():
    check()
    beat("waiting for current boots and clock synchronization")
    with cf.ThreadPoolExecutor(4) as pool:
        hosts=dict(zip(roles,pool.map(lab.host,roles)))
    save(out/"hosts.json",hosts)
    before=lab.wait(lambda:current_agents(hosts),290,4)["baseline"]
    check()
    beat("baseline workers and controller ready")
    workload={}
    for n in workers:
        cached=json.loads(ssh(n,"sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json"))
        workload[n]=design.cached_workload(cached)
        need(len(workload[n])==1,"workload image cache")
    save(out/"setup.json",dict(session=session, baseline=before,workload=workload,utc=time.time(),source=receipt()["sha"],
        sources={p.name:digest(p.read_bytes()) for p in HERE.glob("*.py")}))
    capacity.check_capacity(kub, save, out/"capacity.json", 42)
    beat("decision ledger capacity checked")
    prior_staging()
    (private/"staging").touch()
    (private/"archive.key").write_bytes(secrets.token_bytes(32))
    for n in [PILOT,*workers]:
        ssh(n,"set -e; mkdir -m700 "+base+"; echo "+session+" > "+base+"/owner; mkdir -m700 "+base+"/bin")
        (private/(n+".owned")).touch()
        if n in workers:
            send(n,HERE/"scope_read.py",base+"/bin/scope_read.py")
    clocks_legacy.install(workers)
    clocks_legacy.sample(workers,out,"admission")
    beat("clock qualification and admission complete")


def archive(folder):
    def write(label,obj):
        save(folder/("read-"+str(time.time_ns())+"-"+label+".json.gz"),obj)
    return write


def clear(folder):
    req=verify.load(folder/"plan.json")
    ns=req["namespace"]
    marker=private/ns
    if marker.is_file():
        lab.clear_objects(req,session,archive(folder))
        if lab.owned(ns,session):
            kub("delete namespace "+ns+" --wait=true --timeout=135s",timeout=155)
        need(not lab.owned(ns,session) and not lab.view(T,req),"uncleared namespace")
        if not (folder/"cleanup.json").exists():
            save(folder/"cleanup.json",dict(namespace=ns,utc=time.time(),cleared=True))
        marker.unlink()


def pending():
    for path in private.glob("run-rgs-d1fn-*"):
        clear(out/"attempts"/path.name[-12:])


def restore():
    beat("cleanup and restoration")
    errors={}
    states={}
    def perform(label,func):
        try:
            states[label]=func()
        except Exception as exc:
            traceback.print_exc()
            errors[label]=type(exc).__name__
    perform("namespaces",pending)
    perform("peer",lambda:peer.restore(out,private,session,save))
    if all((private/(n+".owned")).exists() for n in [PILOT,*workers]) and (out/"clocks/admission.json").exists():
        perform("clock",lambda:clocks_legacy.sample(workers,out,"closure"))
    for n in [PILOT,*workers]:
        if (private/(n+".owned")).exists():
            def remove():
                code="""import sys
from pathlib import Path
p=Path('/var/tmp/rg-d1fn')
assert p.resolve()==p and (p/'owner').read_text().strip()==sys.argv[1]
assert not (p/'bin').is_symlink()
for f in (p/'bin').iterdir():
    assert f.name in ('probe_private_clocks.py','replay_private_clocks.py','clocks_legacy.py','scope_read.py')
    f.unlink()
(p/'bin').rmdir()
(p/'owner').unlink()
p.rmdir()"""
                ssh(n,"python3 -IBc "+shlex.quote(code)+" "+session)
                return True
            perform(n,remove)
    def baseline():
        check=lab.wait(lambda:lab.ready(verify.load(out/"hosts.json")),150)
        need(check==reference(),"baseline drift")
        return check
    perform("baseline",baseline)
    save(out/"restored.json",dict(restored=not errors,errors=errors,observations=states,utc=time.time()))
    need(not errors,"restoration")
    beat("restored and verified")



def read_marker(req,n,pod):
    import base64
    from transport import K
    ns=req["namespace"]
    need(n in req["names"] and pod["metadata"]["namespace"]==ns and pod["metadata"]["name"]==n,"read scope")
    c,=pod["status"]["containerStatuses"]
    # One benign read against this immutable, public ConfigMap. No shell or network workload.
    cmd=f"-n {ns} exec {n} -c workload -- /bin/cat {design.PATH}"
    response=ssh(PILOT,K+cmd,timeout=85,measurement=True)
    raw=response["stdout"]
    error=response["stderr"]
    if response["rc"] and b"command terminated with exit code" not in error:
        (private/("read-error-"+str(time.time_ns()))).write_bytes(error)
        raise RuntimeError("no command completion receipt")
    need(len(raw)<2048,"unexpected length")
    return n,dict(uid=pod["metadata"]["uid"],container_id=c["containerID"],path=design.PATH,
        exit=response["rc"],output=base64.b64encode(raw).decode(),sha256=digest(raw),bytes=len(raw),
        stderr_sha256=digest(error),stderr_bytes=len(error))


def measure(folder,req,side,agents):
    node=req[side]
    rg=req["tool"]=="runtimeguard"
    write=archive(folder)
    created=lab.create_pods(req,node)
    save(folder/(side+"-creation.json.gz"),created)
    beat(f"{folder.name} {side} submitted {len(created)} on {node}")
    def running():
        pods=lab.view("pods",req)
        write("pods",pods)
        return pods if lab.healthy(pods,req,node) else None
    pods=lab.wait(running,150,3)
    if rg:
        issued=lab.issue(req,node,created,private,side)
        save(folder/(side+"-issuer.json.gz"),issued)
    if side=="first":
        clocks_legacy.sample(workers,folder,"during")
    beat(folder.name+" "+side+" running, observing policy")
    start=time.monotonic_ns()
    def snapshot():
        elapsed=time.monotonic_ns()-start
        result=dict(side=side,elapsed_ns=elapsed)
        if rg:
            pol,reports=lab.view(P,req),lab.view(T,req)
            result.update(policies=pol,reports=reports)
            write("status",result)
            if set(pol)!=set(req["names"]) or set(reports)!=set(req["names"]):
                return
            if not all((t["status"].get("signature") or {}).get("signature") and
                       t["status"].get("evidenceSequence",0)>0 for t in reports.values()):
                return
            if not all(v["status"].get("observedGeneration") and v["status"].get("decision")
                       for v in pol.values()):
                return
        else:
            result["peer"]=peer.statuses(req,agents)
            write("status",result)
            if not all(st.get("state") for st in result["peer"]["nodes"].values()):
                return
        if elapsed>=40_000_000_000:
            return result
    shot=lab.wait(snapshot,115,3)
    if rg:
        shot.update(issued=issued,decisions=lab.view(D,req))
    pods=running()
    need(pods and all(p["metadata"]["uid"]==created[n]["metadata"]["uid"] for n,p in pods.items()),"identity change")
    scope=lab.scopes(node,pods)
    shot.update(pods=pods,scope=scope,created=created)
    with cf.ThreadPoolExecutor(4) as pool:
        def read(n):
            pair=read_marker(req,n,pods[n])
            save(folder/(side+"-read-"+n[-2:]+".json"),pair[1])
            return pair
        reads=dict(pool.map(read,req["names"]))
    if not rg:
        time.sleep(6)
        shot.update(events=peer.observations(req,node,agents),peer_after=peer.statuses(req,agents))
    shot.update(reads=reads,final=lab.view("pods",req))
    save(folder/(side+".json.gz"),shot)
    if rg:
        save(folder/(side+"-ledger.json"), capacity.diagnostics(shot))
    states=assessment.evaluate(req,verify.load(folder/(side+".json.gz")),side,verify.load(out/"hosts.json"))
    beat(f"{folder.name} {side} recorded {len(reads)}, allowed {sum(x['allowed'] for x in states.values())}, "
         f"active {sum(x['policy_active'] for x in states.values())}")


def acquire(folder,req,agents):
    check()
    if req["tool"] == "runtimeguard":
        capacity.check_capacity(kub, save, folder/"capacity.json", 2*req["count"])
    need(lab.ready(verify.load(out/"hosts.json"))==reference(),"host drift")
    ns=req["namespace"]
    need(not lab.owned(ns,session) and not lab.view(T,req),"namespace occupied")
    struct=dict(apiVersion="v1",kind="Namespace",metadata=dict(name=ns,labels={"d1fn-owner":session}))
    obj=lab.api("create -f -",struct)
    (private/ns).touch()
    save(folder/"namespace.json",dict(name=ns,uid=obj["metadata"]["uid"],session=session))
    lab.wait(lambda:kub("get sa default -n "+ns+" -oname --ignore-not-found").strip(),25)
    cm=lab.api("create -f -",dict(apiVersion="v1",kind="ConfigMap",immutable=True,
          metadata=dict(name="d1-public",namespace=ns),data={"d1-allowed.txt":design.MARKER.decode()}))
    save(folder/"fixture.json",dict(namespace=ns,uid=cm["metadata"]["uid"],immutable=cm["immutable"],data=cm["data"]))
    if req["tool"]=="tetragon":
        need(agents and peer.health()==agents,"Tetragon readiness")
        policy=peer.policy(req)
        state=lab.api("create -f -",policy)
        save(folder/"peer-policy.json",dict(request=policy,uid=state["metadata"]["uid"]))
        def loaded():
            row=peer.statuses(req,agents)
            archive(folder)("tool-status",row)
            return all(assessment.active(s) for s in row["nodes"].values())
        lab.wait(loaded,75,3)
        save(folder/"peer-agents.json",agents)
    clocks_legacy.sample(workers,folder,"before")
    measure(folder,req,"first",agents)
    lab.clear_objects(req,session,archive(folder))
    save(folder/"retired.json",dict(clean=True,utc=time.time()))
    measure(folder,req,"second",agents)
    clocks_legacy.sample(workers,folder,"after")
    pairs,endpoints=assessment.read_pair(folder)
    save(folder/"pairs.json",pairs)
    need(len(pairs)==req["count"],"missing pair")
    totals={k:sum(r[k] for r in pairs) for k in ("identity","allowed_pair","policy_pair")}
    if req["tool"]=="runtimeguard":
        totals["linked_pair"]=sum(r["linked_pair"] for r in pairs)
    else:
        totals["observed_pair"]=sum(r["observed_pair"] for r in pairs)
    # Calibration checks the instruments. Policy verdicts never select the observations.
    if req["phase"]=="pilot":
        need(totals["identity"]==1,"pilot identity")
        if req["tool"]=="runtimeguard":
            need(all(e["signature"] for e in endpoints),"pilot evidence")
            capacity.verify_pilot(totals)
    beat(folder.name+" raw files re-read. Clearing batch")
    clear(folder)
    return totals


def history():
    return sorted([verify.load(p) for p in pub.glob("sessions/*/attempts/*/result.json")],key=lambda r:r["end"])


def attempt(tool,kind,phase,agents=None):
    records=[r for r in history() if r["tool"]==tool and r["kind"]==kind and r["phase"]==phase
             and (phase=="study" or r["session"]==session)]
    if records and records[-1]["status"]=="complete":
        return records[-1]["id"]
    check()
    code=secrets.token_hex(6)
    folder=out/"attempts"/code
    folder.mkdir(parents=True)
    req=design.request(tool,kind,phase,code)
    save(folder/"plan.json",req)
    meta=dict(session=session,start=time.time(),id=code,kind=kind,tool=tool,phase=phase,count=req["count"],
              prior=records[-1]["id"] if records else None,
              sources={p.name:digest(p.read_bytes()) for p in HERE.glob("*.py")},revision=receipt()["sha"])
    save(folder/"start.json",meta)
    beat(code+" "+phase+" "+tool+" "+kind+" "+str(req["count"]))
    try:
        counts=acquire(folder,req,agents)
    except Exception as exc:
        msg=str(exc) if isinstance(exc,(ValueError,RuntimeError,TimeoutError)) and re.fullmatch(r"[a-zA-Z0-9 ._/-]{1,140}",str(exc)) else ""
        save(folder/"result.json",dict(**meta,status="held",reason=type(exc).__name__+" "+msg,end=time.time()))
        beat(code+" held "+type(exc).__name__+" "+msg)
        raise
    save(folder/"result.json",dict(**meta,status="complete",end=time.time(),**counts))
    beat(code+" complete "+phase+" "+tool+" "+kind+" "+str(counts))
    return code


def collect():
    pending()
    for tool in design.TOOLS:
        remaining=[kind for kind in design.KIND if not any(r["tool"]==tool and r["kind"]==kind and
                   r["status"]=="complete" and r["phase"]=="study" for r in history())]
        if not remaining:
            continue
        agents=None
        if tool=="tetragon":
            if (private/"installed").exists():
                agents=lab.wait(peer.health,120)
            else:
                agents=peer.install(out,private,session,save,beat)
        pilot=attempt(tool,"move","pilot",agents)
        (private/"pilot-reviewed").touch()
        beat(tool+" pilot "+pilot+" measurement checks passed")
        for kind in remaining:
            attempt(tool,kind,"study",agents)
    beat("functional batches complete")


try:
    if action=="collect":
        prep()
        collect()
    elif action=="resume":
        collect()
    elif action=="restore":
        restore()
    else:
        raise ValueError("invalid action")
finally:
    close()
