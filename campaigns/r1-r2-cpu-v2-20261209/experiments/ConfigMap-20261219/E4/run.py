"""Run via the E4 supervisor only. Fresh test subjects, no application traffic."""
import concurrent.futures as cf
import time,os,json,gzip,re,sys,traceback,secrets,shlex,shutil
from pathlib import Path
import capacity
import lab,design,clocks_legacy,verify
from design import A,B,D,P,T,need,encode,digest
from transport import HERE,PILOT,CP,kub,ssh,send,close,LAB

action,session=sys.argv[1:]
need(re.fullmatch("[0-9]{8}T[0-9]{6}Z-(solo|split)",session),"session")
private=Path(os.environ["E4_PRIVATE"])
pub=Path(os.environ["E4_PUB"])
need(pub.resolve()==HERE and private.parent.resolve().is_relative_to(pub.resolve()) is False,"isolated paths")
out=pub/"sessions"/session
workers=[A,B] if session.endswith("split") else [A]
roles=[PILOT,CP,*workers]
access=verify.load(private/"lease.json")
need(access["experiment"]=="E4" and set(access["roles"])==set(roles),"reservation")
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
    capacity.check_capacity(kub, save, out/"capacity.json", 21 * sum(2 if k in ("same", "move") else 1 for k in design.KIND))
    beat("decision ledger capacity checked")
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
    for path in private.glob("run-rgs-e4id-*"):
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
    if all((private/(n+".owned")).exists() for n in [PILOT,*workers]) and (out/"clocks/admission.json").exists():
        perform("clock",lambda:clocks_legacy.sample(workers,out,"closure"))
    for n in [PILOT,*workers]:
        if (private/(n+".owned")).exists():
            def remove():
                code="""import sys
from pathlib import Path
p=Path('/var/tmp/rg-e4id')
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
        need(check==verify.load(out/"setup.json")["baseline"],"baseline drift")
        return check
    perform("baseline",baseline)
    save(out/"restored.json",dict(restored=not errors,errors=errors,observations=states,utc=time.time()))
    need(not errors,"restoration")
    beat("restored and verified")


def measure(folder,req,node,side,prior=None):
    ns=req["namespace"]
    change=side=="second" and req["kind"] in ("restart","extra")
    write=archive(folder)
    if not change:
        created=lab.create_pods(req,node)
        save(folder/(side+"-creation.json.gz"),created)
        beat(f"{folder.name} {side} submitted {len(created)} on {node}")
    elif req["kind"]=="extra":
        write("ephemeral",lab.add_container(req,prior["pods"]))
    else:
        beat(folder.name+" waiting for normal completion and restart")
    def running():
        pods=lab.view("pods",req)
        write("pods",pods)
        return pods if lab.healthy(pods,req,node,change) else None
    pods=lab.wait(running,174,3)
    if not change:
        issued=lab.issue(req,node,created,private,side)
        save(folder/(side+"-issuer.json.gz"),issued)
    else:
        issued=prior["issued"]
    beat(f"{folder.name} {side} running, collecting policy and report")
    if side=="first":
        clocks_legacy.sample(workers,folder,"during")
    settling_start=time.monotonic_ns()
    floor={}
    if change:
        # Demand a later signed revision than the first snapshot read after the change.
        observed=lab.view(T,req)
        write("report-floor",observed)
        for name in req["names"]:
            floor[name]=max(prior["reports"][name]["status"]["evidenceSequence"],
                            observed.get(name,{}).get("status",{}).get("evidenceSequence",0))
    def snapshots():
        offset=time.monotonic_ns()-settling_start
        pol=lab.view(P,req)
        reports=lab.view(T,req)
        write("status",dict(policies=pol,reports=reports,side=side,elapsed_ns=offset))
        if offset<40*10**9:
            return
        if set(pol)!=set(req["names"]) or set(reports)!=set(req["names"]):
            return
        if not all((t["status"].get("signature") or {}).get("signature") and t["status"].get("evidenceSequence",0)>floor.get(n,0)
                   for n,t in reports.items()):
            return
        if not all(v["status"].get("observedGeneration") and v["status"].get("decision")
                   for v in pol.values()):
            return
        return pol,reports,offset
    pol,reports,offset=lab.wait(snapshots,95,2)
    decisions=lab.view(D,req)
    pods=running()
    need(pods,"Pod changed before worker reading")
    scope=lab.scopes(node,pods)
    final=lab.view("pods",req)
    result=dict(pods=pods,scope=scope,final=final,policies=pol,decisions=decisions,reports=reports,
                issued=issued,report_floor=floor,elapsed_ns=offset)
    file=folder/(side+".json.gz")
    save(file,result)
    save(folder/(side+"-ledger.json"), capacity.diagnostics(result))
    details=verify.stage(req,verify.load(file),side,verify.load(out/"hosts.json"))
    beat(f"{folder.name} {side} {len(details)} objects, "+str(sum(r["linked"] for r in details.values()))+" linked")
    return result


def acquire(folder,req):
    check()
    size = 2 if req["kind"] in ("same","move") else 1
    capacity.check_capacity(kub, save, folder/"capacity.json", size*req["count"])
    hosts=verify.load(out/"hosts.json")
    need(lab.ready(hosts)==verify.load(out/"setup.json")["baseline"],"host drift")
    ns=req["namespace"]
    need(not lab.owned(ns,session) and not lab.view(T,req),"namespace occupied")
    struct=dict(apiVersion="v1",kind="Namespace",metadata=dict(name=ns,labels={"e4id-owner":session}))
    obj=lab.api("create -f -",struct)
    (private/ns).touch()
    save(folder/"namespace.json",dict(name=ns,uid=obj["metadata"]["uid"],session=session))
    lab.wait(lambda:kub("get sa default -n "+ns+" -oname --ignore-not-found").strip(),25)
    clocks_legacy.sample(workers,folder,"before")
    prior=measure(folder,req,A,"first")
    if req["kind"] in ("same","move"):
        lab.clear_objects(req,session,archive(folder))
        save(folder/"retired.json",dict(clean=True,utc=time.time()))
    measure(folder,req,req["second"],"second",prior)
    clocks_legacy.sample(workers,folder,"after")
    pairs,endpoints=verify.replay(folder)
    save(folder/"pairs.json",pairs)
    need(len(pairs)==req["count"],"missing pair")
    totals=dict(linked=sum(r["linked_pair"] for r in pairs),signed=sum(r["signed_pair"] for r in pairs),
                lifecycle=sum(r["lifecycle"] for r in pairs))
    if req["phase"]=="pilot":
        need(all(totals.values()),"pilot linkage")
    beat(folder.name+" archives re-read, clearing batch")
    clear(folder)
    return totals


def attempt(kind,phase):
    history=[verify.load(f) for f in pub.glob("sessions/*/attempts/*/result.json")]
    history=sorted([r for r in history if r["kind"]==kind and r["phase"]==phase
                    and (phase=="study" or r["session"]==session)],key=lambda r:r["end"])
    if history and history[-1]["status"]=="complete":
        return history[-1]["id"]
    check()
    code=secrets.token_hex(6)
    folder=out/"attempts"/code
    folder.mkdir(parents=True)
    req=design.request(kind,phase,code)
    save(folder/"plan.json",req)
    meta=dict(session=session,start=time.time(),id=code,kind=kind,phase=phase,count=req["count"],
              prior=history[-1]["id"] if history else None,
              sources={p.name:digest(p.read_bytes()) for p in HERE.glob("*.py")},revision=receipt()["sha"])
    save(folder/"start.json",meta)
    beat(code+" "+phase+" "+kind+" "+str(req["count"]))
    try:
        counts=acquire(folder,req)
    except Exception as exc:
        msg=str(exc) if isinstance(exc,(ValueError,RuntimeError,TimeoutError)) and re.fullmatch(r"[a-zA-Z0-9 ._/-]{1,140}",str(exc)) else ""
        save(folder/"result.json",dict(**meta,status="held",reason=type(exc).__name__+" "+msg,end=time.time()))
        beat(code+" held "+type(exc).__name__+" "+msg)
        raise
    save(folder/"result.json",dict(**meta,status="complete",end=time.time(),**counts))
    beat(code+" complete "+phase+" "+kind+" "+str(counts))
    return code


def collect():
    pending()
    for kind in (["move"] if B in workers else ["restart"]):
        earlier=[verify.load(f) for f in pub.glob("sessions/*/attempts/*/result.json")]
        if any(r["phase"]=="study" and r["kind"]==kind and r["status"]=="complete" for r in earlier):
            continue
        pilot=attempt(kind,"pilot")
        (private/"pilot-reviewed").touch()
        beat(kind+" pilot "+pilot+" passed automatic checks")
        attempt(kind,"study")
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
