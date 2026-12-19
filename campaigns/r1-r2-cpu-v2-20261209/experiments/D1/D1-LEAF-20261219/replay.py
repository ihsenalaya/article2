"""Reproduce the D1 positive lifecycle study using only public measurement files."""
import argparse
import csv
import json
from pathlib import Path
import assessment
import capacity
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
    need(req["tool"]=="runtimeguard","follow-up tool")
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


def storage(path, planned):
    data=load(path)
    used=data["used_bytes"]
    need(type(used) is int and 0<used<=capacity.LIMIT and data["records"]>0
         and data["free_bytes"]==capacity.LIMIT-used
         and data["planned_records"]==planned
         and data["allowed_bytes_each"]==capacity.PER_DECISION
         and data["margin_bytes"]==capacity.MARGIN
         and data["required_free_bytes"]==planned*capacity.PER_DECISION+capacity.MARGIN
         and data["free_bytes"]>=data["required_free_bytes"] and data["admitted"] is True,
         "capacity admission")
    return data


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
    need(req["tool"]=="runtimeguard","unexpected tool")
    admission=storage(folder/"capacity.json",2*req["count"])
    need(result["start"]<=admission["utc"]<=result["end"],"admission chronology")
    retired=[load(p) for p in sorted(folder.glob("read-*-retired-reports.json.gz"))]
    need(len(retired)==2 and all(r["namespace"]==ns["name"] and r["empty_reads"]>=4 for r in retired),
         "retirement receipts")
    deleted=[load(p) for p in sorted(folder.glob("read-*-retire-pods.json.gz"))]
    need(len(deleted)==2,"deletion receipts")
    for record,side in zip(deleted,("first","second")):
        need({n:v["metadata"]["uid"] for n,v in record.items()}==
             {s["name"]:s["uid"] for s in states if s["side"]==side},"retired identities")
    details=[]
    for side in ("first","second"):
        shot=load(folder/(side+".json.gz"))
        count=selected(req,side,shot,polls)
        need(load(folder/(side+"-creation.json.gz"))==shot["created"],"creation")
        ledger=load(folder/(side+"-ledger.json"))
        need(ledger==capacity.diagnostics(shot) and ledger["policies"]==req["count"],"storage diagnostics")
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
        for state in states:
            if state["side"]!=side:
                continue
            n=state["name"]
            state["status_polls"]=count
            need(shot["reads"][n]==load(folder/(side+"-read-"+n[-2:]+".json")),"read receipt")
            state.pop("observer_events",None)
            state["ledger_size_errors_in_snapshot"]=ledger["size_errors"]
    for k in ("identity","allowed_pair","policy_pair","linked_pair"):
        need(sum(r[k] for r in pairs)==result[k],"aggregate "+k)
    return pairs,states,details


def restore(session,reservation):
    setup=load(session/"setup.json")
    baseline=setup["baseline"]
    admitted=load(session/"admitted.json")
    corrected=admitted["baseline"]
    result=load(session/"restored.json")
    final=result["observations"]
    original=load(d.HERE/"images.json")
    cached=load(session/"cache.json")
    need(result["restored"] and not result["errors"] and reservation["restore_rc"]==0 and
         reservation["deallocated"]==4 and not final["peer"]["installed"] and
         reservation["opened_utc"]<setup["utc"]<admitted["utc"]<result["utc"]<=reservation["confirmed_utc"],
         "restoration")
    need(all(baseline[k]==corrected[k]==final["baseline"][k] for k in ("versions","manager")) and
         baseline["manager"]==original["manager"],"deployment scope")
    for n in ("manager",A,B):
        receipt=load(session/("switch-"+n+".json"))
        returned=final["templates"][n]
        need(receipt["uid"]==returned["uid"] and receipt["sha256"]!=receipt["original"] and
             returned["original"]==returned["sha256"]==receipt["original"] and
             setup["utc"]<=receipt["utc"]<=admitted["utc"]<returned["utc"]<=result["utc"],
             "template restoration")
        if n=="manager":
            continue
        live=admitted["live"][n]
        active=corrected["agents"][n]
        need(baseline["agents"][n]["image"]==final["baseline"]["agents"][n]["image"]==original["agent"]
             and active["image"]==verify.AGENT==cached[n]["image"] and live["state"]=="CONTAINER_RUNNING"
             and active["cid"]=="containerd://"+live["id"] and active["restarts"]==live["metadata"]["attempt"]
             and len({b["agents"][n]["uid"] for b in (baseline,corrected,final["baseline"])})==3,
             "agent image rollout")


def coverage(pairs,states,details):
    expected=[(r["tool"],r["placement"],r["rep"]) for r in d.roster()]
    need([(r["tool"],r["placement"],r["rep"]) for r in pairs]==expected,"fixed roster")
    need(len(pairs)==20 and len(states)==len(details)==40,"state count")
    need({r["uid"] for r in states}=={r["uid"] for r in details},"mismatched detail rows")
    for key in ("uid","cid"):
        need(len({r[key] for r in states})==40,"duplicate "+key)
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
                **{k:count(p,k) for k in ("identity","allowed_pair","policy_pair","linked_pair","both_report_leaf")},
                states=len(s),**{k:count(s,k) for k in ("allowed","policy_active","signature","linked","report_leaf",
                    "listed_leaf")}))
    return grouped


def main(root,dest):
    need((root/"roster.csv").read_bytes()==d.plan(),"roster file")
    pairs,states,details,pilots,calibration=[],[],[],[],[]
    reservations,attempts,clocks=[],[],[]
    ready=set()
    held=[]
    for session in sorted((root/"sessions").iterdir()):
        reservation=power_review.review(session)
        reservations.append(reservation)
        restore(session,reservation)
        admission=storage(session/"capacity.json",42)
        need(reservation["opened_utc"]<=admission["utc"]<=reservation["confirmed_utc"],"session admission")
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
                  "revision","status","reason","identity","allowed_pair","policy_pair","linked_pair")}
            attempts.append(row)
            if r["status"]=="held":
                held.append(r["id"])
                need(r.get("reason") and (not (folder/"namespace.json").exists() or
                     load(folder/"cleanup.json")["cleared"]),"unresolved technical attempt")
                continue
            need(r["status"]=="complete","attempt state")
            p,s,detail=process(folder,req,r)
            for pair in p:
                need(pair.pop("observed_pair") is None,"unexpected event endpoint")
                first,second=[item for item in s if item["rep"]==pair["rep"]]
                need(first["uid"]==pair["first_uid"] and second["uid"]==pair["second_uid"],"state join")
                pair["both_report_leaf"]=first["report_leaf"] and second["report_leaf"]
            key=(session.name,r["tool"])
            if r["phase"]=="pilot":
                need(req["kind"]=="move" and key not in ready and len(p)==1 and p[0]["identity"] and
                     all(v["signature"] and v["report_leaf"] and v["applied_leaf"] for v in detail),"calibration")
                capacity.verify_pilot(p[0])
                ready.add(key)
                pilots.extend(p)
                calibration.extend(s)
            else:
                need(key in ready,"missing prior calibration")
                pairs.extend(p)
                states.extend(s)
                details.extend(detail)
    coverage(pairs,states,details)
    need(len(pilots)==1 and len(calibration)==2,"one excluded calibration pair")
    need(not {r["uid"] for r in calibration} & {r["uid"] for r in states},"shared pilot")
    dest.mkdir(parents=True,exist_ok=False)
    for name,rows in [("reservations",reservations),("attempts",attempts),("clocks",clocks),("pilots",pilots),
                      ("pilot_states",calibration),("pairs",pairs),("states",states),("runtimeguard",details),
                      ("counts",summaries(pairs,states))]:
        table(dest,name,rows)
    closure=dict(functional_pairs=len(pairs),identity_pairs=count(pairs,"identity"),
        both_reads=count(pairs,"allowed_pair"),states=len(states),successful_reads=count(states,"allowed"),
        rg_linked_pairs=count(pairs,"linked_pair"),policy_active_states=count(states,"policy_active"),
        active_pairs=count(pairs,"policy_pair"),signature_states=count(states,"signature"),
        report_leaf_states=count(states,"report_leaf"),both_report_leaf=count(pairs,"both_report_leaf"),
        listed_leaf_states=count(states,"listed_leaf"),
        ledger_size_errors=sum(load(root/"sessions"/r["session"]/"attempts"/r["id"]/(side+"-ledger.json"))["size_errors"]
            for r in attempts if r["phase"]=="study" and r["status"]=="complete" for side in ("first","second")),
        pilot_pairs=len(pilots),held_attempts=held,unfilled_slots=len(d.roster())-len(pairs),full_security_protocol_credit=0,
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
