"""Reproduce the D1 positive lifecycle study using only public measurement files."""
import argparse
import csv
import json
from pathlib import Path
import assessment
import clock_review
import design as d
import figure
import power_review
import verify
from design import A,B,need
from verify import load


def table(dest,name,rows):
    need(rows,"empty "+name)
    with (dest/(name+".csv")).open("w",encoding="utf-8",newline="") as file:
        w=csv.DictWriter(file,list(rows[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def eligible(req,poll):
    if poll["elapsed_ns"]<40_000_000_000:
        return False
    if req["tool"]=="tetragon":
        nodes=poll["peer"]["nodes"]
        return set(nodes)=={A,B} and all(row.get("state") for row in nodes.values())
    pol,rep=poll["policies"],poll["reports"]
    return (set(pol)==set(rep)==set(req["names"]) and all(
        (r["status"].get("signature") or {}).get("signature") and
        r["status"].get("evidenceSequence",0)>0 for r in rep.values()) and all(
        r["status"].get("observedGeneration") and r["status"].get("decision") for r in pol.values()))


def selected(req,side,shot,polls):
    same=[r for r in polls if r["side"]==side]
    need(all(a["elapsed_ns"]<b["elapsed_ns"] for a,b in zip(same,same[1:])),"poll order")
    hits=[r for r in same if eligible(req,r)]
    need(len(hits)==1 and hits[0]==same[-1] and
         all(shot[k]==v for k,v in hits[0].items()),"selection")
    return len(same)


def audit_exports(folder,req):
    loaded=load(folder/"peer-agents.json")
    receipts=list(folder.parent.parent.glob("peer-installed-*.json"))
    need(len(receipts)==1 and load(receipts[0])["pods"]==loaded,"observer baseline")
    policy=load(folder/"peer-policy.json")
    polls=[load(f) for f in sorted(folder.glob("read-*-tool-status.json.gz"))]
    need(polls and polls[-1]["uid"]==policy["uid"] and set(polls[-1]["nodes"])=={A,B} and
         all(assessment.active(r) for r in polls[-1]["nodes"].values()),"startup observation")
    spec=policy["request"]
    hook,=spec["spec"]["lsmhooks"]
    selector,=hook["selectors"]
    need(spec["metadata"]==dict(namespace=req["namespace"],name="d1-"+req["id"]) and
         hook["hook"]=="file_open" and selector["matchActions"]==[dict(action="Post")] and
         selector["matchArgs"]==[dict(index=0,operator="Equal",values=[d.PATH])] and
         spec["spec"]["podSelector"]["matchLabels"]==dict(study="d1-functional",batch=req["id"]),
         "observer scope")
    pin,=[c["image"] for doc in load(d.HERE/"tetragon.json") if doc["kind"]=="DaemonSet"
          for c in doc["spec"]["template"]["spec"]["containers"] if c["name"]=="export-stdout"]
    samples=[load(folder/("export-"+label+".json")) for label in ("before","middle","after")]
    need(all(l["utc"]<r["utc"] for l,r in zip(samples,samples[1:])),"export chronology")
    for v in samples:
        need(set(v["rows"])=={A,B},"export workers")
        for worker,row in v["rows"].items():
            need(row["uid"]==loaded[worker+"/tetragon"]["uid"] and
                 pin.split("@")[-1]==row["imageID"].split("@")[-1] and row["ready"]
                 and "running" in row["state"],"export identity")
    need(samples[0]["rows"]==samples[1]["rows"]==samples[2]["rows"],"export change")
    return policy["uid"]


def marker(e):
    return (e.get("action")=="KPROBE_ACTION_POST" and e["process"].get("binary")=="/bin/cat"
            and e["process"].get("arguments")==d.PATH
            and any(a.get("file_arg",{}).get("path")==d.PATH for a in e.get("args",[])))


def index_events(folder,req,states):
    rows=[]
    for side in ("first","second"):
        events=load(folder/(side+".json.gz"))["events"]
        for pos,event in enumerate(events):
            e=event["process_lsm"]
            pod=e["process"]["pod"]
            matches=[r for r in states if assessment.match_event(
                event,req,r["worker"],r["name"],r["uid"],r["cid"])]
            state=matches[0] if len(matches)==1 else {}
            rows.append(dict(attempt=folder.name,placement=req["kind"],snapshot=side,position=pos,
                name=pod["name"],uid=pod["uid"],worker=event["node_name"],rep=state.get("rep"),
                matched_state=state.get("side"),current=state.get("side")==side,marker=marker(e),
                process_key=d.digest(e["process"].get("exec_id","").encode()),event_time=event.get("time"),
                event_sha256=d.digest(d.encode(event))))
    return rows


def streams(folder,req,states):
    from collections import Counter
    rows=[]
    for side in ("first","second"):
        path=folder/("stream-"+side+".json.gz")
        data=load(path)
        node=req[side]
        agent=load(folder/"peer-agents.json")[node+"/tetragon"]
        need(data["node"]==node and agent["name"]==data["pod"] and data["start"]<data["end"],"exporter stream")
        primary=load(folder/(side+".json.gz"))["events"]
        for s in states:
            if side!=s["side"]:
                continue
            def scope(events):
                return [e for e in events if assessment.match_event(
                    e,req,node,s["name"],s["uid"],s["cid"]) and marker(e["process_lsm"])]
            p,t=scope(primary),scope(data["events"])
            a,b=(Counter(d.digest(d.encode(e)) for e in items) for items in (p,t))
            rows.append(dict(attempt=folder.name,placement=req["kind"],rep=s["rep"],side=side,uid=s["uid"],
                stream_rc=data["rc"],primary=len(p),stream=len(t),overlap=sum((a&b).values()),
                primary_only=sum((a-b).values()),stream_only=sum((b-a).values()),
                union_processes=len({e["process_lsm"]["process"]["exec_id"] for e in p+t})))
    return rows


def process(folder,req,result):
    pairs,states=assessment.read_pair(folder)
    need(load(folder/"pairs.json")==pairs and len(pairs)==req["count"],"pair receipts")
    session=folder.parent.parent
    hosts=load(session/"hosts.json")
    ns=load(folder/"namespace.json")
    need(ns["session"]==session.name and ns["name"]==req["namespace"] and ns["uid"],"namespace")
    cleaned=load(folder/"cleanup.json")
    need(cleaned["cleared"] and cleaned["namespace"]==ns["name"] and
         result["start"]<load(folder/"retired.json")["utc"]<cleaned["utc"]<=result["end"],"cleanup")
    polls=[load(f) for f in sorted(folder.glob("read-*-status.json.gz")) if f.name.split("-",2)[2]=="status.json.gz"]
    rg=req["tool"]=="runtimeguard"
    retired=[load(p) for p in sorted(folder.glob("read-*-retired-reports.json.gz"))]
    need(len(retired)==2 and all(r["namespace"]==ns["name"] and r["empty_reads"]>=4 for r in retired),
         "retirement receipts")
    deleted=[load(p) for p in sorted(folder.glob("read-*-retire-pods.json.gz"))]
    need(len(deleted)==2,"deletion receipts")
    for record,side in zip(deleted,("first","second")):
        need({n:v["metadata"]["uid"] for n,v in record.items()}==
             {s["name"]:s["uid"] for s in states if s["side"]==side},"retired identities")
    if not rg:
        policy=audit_exports(folder,req)
    details=[]
    for side in ("first","second"):
        shot=load(folder/(side+".json.gz"))
        count=selected(req,side,shot,polls)
        need(load(folder/(side+"-creation.json.gz"))==shot["created"],"creation")
        if rg:
            need(load(folder/(side+"-issuer.json.gz"))==shot["issued"],"issuance")
            for n,row in verify.stage(req,shot,side,hosts).items():
                s=shot["policies"][n]["status"]
                cond=[q for q in s.get("conditions",[]) if q["type"]=="Verified"]
                issued=shot["issued"][n]
                need(issued["pod_uid"]==row["uid"] and
                     issued["obj"]["metadata"]["uid"]==row["decision_uid"],"fresh issue")
                applied=list(map(str,s.get("appliedCgroupIDs",[])))
                row.update(issuer_pod_uid=issued["pod_uid"],decision=s.get("decision"),
                           listed_groups="|".join(applied),report_in_applied=str(row["reported_group"]) in applied,
                           verification=s.get("verificationStatus"),reason=" | ".join(q["reason"] for q in cond),
                           message=" | ".join(q.get("message","") for q in cond))
                details.append(row)
        else:
            need(shot["peer"]["uid"]==policy,"observer policy")
            for obs in (shot["peer"],shot["peer_after"]):
                h,=obs["spec"]["lsmhooks"]
                need(h["hook"]=="file_open" and
                     h["selectors"]==load(folder/"peer-policy.json")["request"]["spec"]["lsmhooks"][0]["selectors"],
                     "observed scope")
                for status in obs["nodes"].values():
                    if status:
                        need(status["namespace"]==req["namespace"] and status["name"]=="d1-"+req["id"]
                             and status.get("mode")=="TP_MODE_MONITOR_ONLY","observer identity")
        for state in states:
            if state["side"]!=side:
                continue
            n=state["name"]
            state["status_polls"]=count
            need(shot["reads"][n]==load(folder/(side+"-read-"+n[-2:]+".json")),"read receipt")
            state["exact_events"]=None
            state["distinct_read_processes"]=None
            if not rg:
                matches=[e["process_lsm"] for e in shot["events"] if assessment.match_event(
                    e,req,state["worker"],n,state["uid"],state["cid"])]
                exact=[e for e in matches if marker(e)]
                state["exact_events"]=len(exact)
                state["distinct_read_processes"]=len({e["process"]["exec_id"] for e in exact})
    for k in ("identity","allowed_pair","policy_pair","linked_pair" if rg else "observed_pair"):
        need(sum(r[k] for r in pairs)==result[k],"aggregate "+k)
    return pairs,states,details


def restore(session,reservation):
    setup=load(session/"setup.json")
    baseline=setup["baseline"]
    if (session/"admitted.json").exists():
        admitted=load(session/"admitted.json")
        before=baseline
        baseline=admitted["baseline"]
        need(all(before[k]==baseline[k] for k in ("versions","manager")),"admission inventory")
        for node in (A,B):
            original,current=before["agents"][node],baseline["agents"][node]
            live=admitted["live"][node]
            need(all(original[k]==current[k] for k in ("uid","image")) and
                 original["cid"]!=current["cid"]=="containerd://"+live["id"] and
                 original["restarts"]+1==current["restarts"]==live["metadata"]["attempt"] and
                 live["state"]=="CONTAINER_RUNNING" and setup["utc"]<int(live["createdAt"])/1e9<admitted["utc"],
                 "admission correction")
    result=load(session/"restored.json")
    final=result["observations"]
    need(result["restored"] and not result["errors"] and final["baseline"]==baseline and
         reservation["restore_rc"]==0 and reservation["deallocated"]==4 and
         reservation["opened_utc"]<setup["utc"]<result["utc"]<=reservation["confirmed_utc"],"restoration")
    peer=final["peer"]
    if peer["installed"]:
        first=load(session/"peer-initial.json")
        need(not first["existing"] and peer["crds_after"]==first["crds"] and
             peer["pods_remaining"]==0,"temporary chart")
        for f in session.glob("peer-installed-*.json"):
            receipt=load(f)
            chart=load(d.HERE/"tetragon.json")
            for item in chart:
                item["metadata"].setdefault("labels",{})["d1-functional-owner"]=session.name
            need(d.digest(d.encode(dict(apiVersion="v1",kind="List",items=chart)))==receipt["manifest_sha256"]
                 and sorted(receipt["resources"])==peer["resources_removed"] and
                 all(v["owner"]==session.name for v in receipt["resources"].values()),"tool restoration")


def coverage(pairs,states,details):
    expected=[(r["tool"],r["placement"],r["rep"]) for r in d.roster()]
    need([(r["tool"],r["placement"],r["rep"]) for r in pairs]==expected,"fixed roster")
    need(len(states)==80 and len(details)==40,"state count")
    for key in ("uid","cid"):
        need(len({r[key] for r in states})==80,"duplicate "+key)
    for key in ("uid","token_sha256","decision_uid","policy_uid","report_uid"):
        need(len({r[key] for r in details})==40,"duplicate RG "+key)


def count(rows,field):
    v=[r[field] for r in rows if r[field] is not None]
    return sum(v) if v else None


def summaries(pairs,states):
    grouped=[]
    for tool in d.TOOLS:
        for kind in d.KIND:
            def group(rows):
                return [r for r in rows if r["tool"]==tool and r["placement"]==kind]
            p,s=group(pairs),group(states)
            grouped.append(dict(tool=tool,placement=kind,pairs=len(p),
                **{k:count(p,k) for k in ("identity","allowed_pair","policy_pair","linked_pair","observed_pair")},
                states=len(s),**{k:count(s,k) for k in ("allowed","policy_active","signature","linked","report_leaf",
                    "listed_leaf","observer_events","exact_events","distinct_read_processes")}))
    return grouped


def main(root,dest):
    need((root/"roster.csv").read_bytes()==d.plan(),"roster file")
    pairs,states,details,pilots,calibration=[],[],[],[],[]
    reservations,attempts,clocks=[],[],[]
    events=[]
    stream_checks=[]
    ready=set()
    held=[]
    for session in sorted((root/"sessions").iterdir()):
        reservation=power_review.review(session)
        reservations.append(reservation)
        restore(session,reservation)
        clock_review.diagnostics(session,clocks)
        prior=reservation["opened_utc"]
        for folder in sorted((session/"attempts").iterdir(),key=lambda p:load(p/"start.json")["start"]):
            start=load(folder/"start.json")
            req=load(folder/"plan.json")
            r=load(folder/"result.json")
            need(start["session"]==session.name and all(r[k]==v for k,v in start.items())
                 and all(req[k]==r[k] for k in ("id","tool","kind","phase","count"))
                 and req==d.request(r["tool"],r["kind"],r["phase"],folder.name)
                 and prior<=r["start"]<r["end"]<=reservation["confirmed_utc"],"attempt chronology")
            prior=r["end"]
            row={k:r.get(k) for k in ("session","id","phase","tool","kind","count","start","end","prior",
                  "revision","status","reason","identity","allowed_pair","policy_pair","linked_pair","observed_pair")}
            attempts.append(row)
            if r["status"]=="held":
                held.append(r["id"])
                need(r.get("reason") and (not (folder/"namespace.json").exists() or
                     load(folder/"cleanup.json")["cleared"]),"unresolved technical attempt")
                continue
            need(r["status"]=="complete","attempt state")
            p,s,detail=process(folder,req,r)
            key=(session.name,r["tool"])
            if r["phase"]=="pilot":
                need(key not in ready and len(p)==1 and p[0]["identity"] and
                     all(v["signature"] for v in detail),"calibration")
                ready.add(key)
                pilots.extend(p)
                calibration.extend(s)
            else:
                need(key in ready,"missing prior calibration")
                pairs.extend(p)
                states.extend(s)
                details.extend(detail)
                if r["tool"]=="tetragon":
                    events.extend(index_events(folder,req,s))
                    stream_checks.extend(streams(folder,req,s))
    coverage(pairs,states,details)
    need(sum(r["current"] for r in events)==count(states,"observer_events") and
         sum(r["current"] and r["marker"] for r in events)==count(states,"exact_events"),"event index")
    need(not {r["uid"] for r in calibration} & {r["uid"] for r in states},"shared pilot")
    dest.mkdir(parents=True,exist_ok=False)
    for name,rows in [("reservations",reservations),("attempts",attempts),("clocks",clocks),("pilots",pilots),
                      ("pilot_states",calibration),("pairs",pairs),("states",states),("runtimeguard",details),
                      ("tetragon_events",events),("stream_checks",stream_checks),("counts",summaries(pairs,states))]:
        table(dest,name,rows)
    closure=dict(functional_pairs=len(pairs),identity_pairs=count(pairs,"identity"),
        both_reads=count(pairs,"allowed_pair"),states=len(states),successful_reads=count(states,"allowed"),
        rg_linked_pairs=count(pairs,"linked_pair"),tetragon_event_pairs=count(pairs,"observed_pair"),
        pilot_pairs=len(pilots),held_attempts=held,unfilled_slots=40-len(pairs),full_security_protocol_credit=0,
        reservations=len(reservations),vm_roles_deallocated_last=reservations[-1]["deallocated"],
        estimated_vm_usd=round(sum(r["estimate_usd"] for r in reservations),6),
        reserved_elapsed_s=round(sum(r["elapsed_s"] for r in reservations),3),
        clock_requested=count(clocks,"requested"),clock_observed=count(clocks,"observed"),
        clock_usable=count(clocks,"usable"),max_selected_width_ns=max(r["width_ns"] for r in clocks),
        max_selected_realtime_width_ns=max(r["realtime_width_ns"] for r in clocks))
    (dest/"closure.json").write_bytes((json.dumps(closure,sort_keys=True,indent=2)+"\n").encode())
    figure.render(pairs,dest)
    print("Functional pairs",len(pairs),"states",len(states),"held",len(held),"calibration pairs",len(pilots))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=d.HERE)
    parser.add_argument("dest",type=Path)
    options=parser.parse_args()
    main(options.root,options.dest)
