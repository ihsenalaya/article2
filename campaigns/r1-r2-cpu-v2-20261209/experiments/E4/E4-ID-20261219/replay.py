"""Reproduce the E4-ID functional dataset without cluster or cloud access."""
from pathlib import Path
import argparse
import csv
import hashlib
import json
from collections import Counter

import design
from design import A,B,HERE,need,digest
import verify
import power_review
import figure
import clocks_legacy
import replay_private_clocks


def table(path,rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open("x",encoding="utf-8",newline="") as out:
        w=csv.DictWriter(out,fields,lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def diagnostics(folder,hosts,label):
    files=folder/"clocks"
    raw=verify.load(files/(label+".json"))
    summary=replay_private_clocks.summarize(raw)
    need(summary==verify.load(files/(label+"-summary.json")),"clock replay")
    anchors=verify.load(files/(label+"-anchors.json"))
    need(raw["label"]==label and raw["reference"]=="runtimeguard-pilot","wrong label")
    need({k:digest((HERE/k).read_bytes()) for k in clocks_legacy.TOOLS}==raw["tools_sha256"],"clock program")
    need(sorted(i["node"] for i in raw["observations"])==sorted(n for n in (A,B) if n in hosts),"clock roster")
    for record in raw["observations"]:
        n=record["node"]
        a=clocks_legacy.anchor(record,summary["nodes"][n])
        need(a==anchors[n] and a["pilot_boot_id"]==hosts["runtimeguard-pilot"]["boot"]
             and a["worker_boot_id"]==hosts[n]["boot"],"clock identity")
        yield dict(folder=folder.name,node=n,label=label,
                   observed=sum(r["status"]=="observed" for r in record["samples"]),
                   width_ns=a["width_ns"],lower_ns=a["lower_ns"],upper_ns=a["upper_ns"],
                   pilot_mono_ns=a["pilot_mono_ns"])


def verify_receipts(folder,stats,setup):
    for side in ("first","second"):
        state=verify.load(folder/(side+".json.gz"))
        for r in stats:
            if r["side"]!=side:
                continue
            n=r["name"]
            t=state["reports"][n]["status"]
            p=state["policies"][n]
            r["decision_reference_match"]=bool(t.get("decisionID")) and t["decisionID"]==p["spec"].get("binding",{}).get("decisionID")
            r["evidence_mode_match"]=bool(t.get("evidenceMode")) and t["evidenceMode"]==p["status"].get("evidenceMode")
            r["workload_match"]=r["image_id"] in (design.IMAGE,setup["workload"][r["node"]][0]["id"])
            r["policy_spec_hash_match"]=digest(design.encode({k:v for k,v in p["spec"].items()
                                           if k!="derivation"}))==p["spec"].get("derivation",{}).get("policyHash")
            r["workload_permission_list_match"]=set(p["spec"].get("exec",{}).get("allowedPaths",[]))=={"/bin/busybox","/bin/sleep"}
        create=folder/(side+"-creation.json.gz")
        if create.exists():
            initial=verify.load(create)
            need(verify.load(folder/(side+"-issuer.json.gz"))==state["issued"],"issuer snapshot")
            need(all(v["metadata"]["uid"]==state["pods"][n]["metadata"]["uid"] for n,v in initial.items()),
                 "creation identity")
        else:
            need(side=="second" and state["issued"]==verify.load(folder/"first.json.gz")["issued"],"retained decision")
            need(all(t["status"]["evidenceSequence"]>state["report_floor"][n] for n,t in state["reports"].items()),
                 "later signed observation")


def analyze(root,dest):
    need(not dest.exists(),"fresh output required")
    need((root/"roster.csv").read_bytes()==design.plan(),"roster changed")
    logs,clocks,pairs,details,attempts=[],[],[],[],[]
    consumed=set()
    trials=set()
    for session in sorted((root/"sessions").iterdir()):
        review=power_review.review(session)
        if logs:
            need(logs[-1]["confirmed_utc"]<review["opened_utc"],"overlap")
        logs.append(review)
        if (session/"setup.json").exists():
            hosts=verify.load(session/"hosts.json")
            setup=verify.load(session/"setup.json")
            restored=verify.load(session/"restored.json")
            need(restored["restored"] and setup["baseline"]==restored["observations"]["baseline"]
                 and review["restore_rc"]==0,"restoration")
            for label in ("admission","closure"):
                clocks.extend(diagnostics(session,hosts,label))
        batches=sorted((session/"attempts").glob("*"),key=lambda f:verify.load(f/"start.json")["start"])
        pilots=set()
        for folder in batches:
            start=verify.load(folder/"start.json")
            info=verify.load(folder/"result.json")
            plan=verify.load(folder/"plan.json")
            need(all(info[k]==v for k,v in start.items()) and folder.name==info["id"]==plan["id"]
                 and info["session"]==session.name and all(info[k]==plan[k] for k in ("kind","phase","count")),
                 "attempt inventory")
            need(review["opened_utc"]<=info["start"]<=info["end"]<=review["confirmed_utc"],"reservation window")
            kind=info["kind"]
            need((kind=="move")==session.name.endswith("-split"),"worker set")
            need(info["phase"]=="pilot" or kind in pilots,"pilot needed")
            attempts.append({k:v for k,v in info.items() if k!="sources"})
            if info["status"]!="complete":
                need(info["status"]=="held" and info["reason"],"unclassified")
                continue
            need(verify.load(folder/"cleanup.json")["cleared"],"cleanup")
            need((folder/"retired.json").exists()==(kind in ("same","move")),"retirement")
            match,stats=verify.replay(folder)
            verify_receipts(folder,stats,setup)
            need(match==verify.load(folder/"pairs.json") and len(match)==plan["count"],"saved comparison")
            need(all(sum(row[k] for row in match)==info[col] for k,col in
                     (("signed_pair","signed"),("linked_pair","linked"),("lifecycle","lifecycle"))),"recorded counts")
            population={r["uid"] for r in stats}
            need(not consumed.intersection(population),"Pod reused across batches")
            consumed.update(population)
            for label in ("before","during","after"):
                clocks.extend(diagnostics(folder,hosts,label))
            if info["phase"]=="pilot":
                need(kind not in pilots and info["signed"]==info["linked"]==info["lifecycle"]==1,"pilot mismatch")
                pilots.add(kind)
            else:
                need(kind not in trials,"duplicate condition")
                trials.add(kind)
                pairs.extend(match)
            details.extend(stats)

    order=lambda row:(design.KIND.index(row["kind"]),row["rep"])
    pairs.sort(key=order)
    need([(r["kind"],r["rep"]) for r in pairs]==[(r["kind"],r["rep"]) for r in design.roster()],"incomplete")
    main=[r for r in details if r["phase"]=="study"]
    need(len(main)==160 and len({r["report_digest"] for r in main})==160,"snapshot coverage")
    need(len({r["cid"] for r in main})==160,"container reuse")
    keys=("uid_changed","node_changed","container_changed","cgroup_changed","policy_changed",
          "lifecycle","signed_pair","linked_pair","both_applied_leaf","new_report")
    totals=[]
    for kind in design.KIND:
        group=[r for r in pairs if r["kind"]==kind]
        totals.append(dict(kind=kind,pairs=len(group),**{k:sum(r[k] for r in group) for k in keys}))
    summary=dict(study="E4-ID",security_trials_credited=0,pairs=len(pairs),states=len(main),
                 pods=len({r["uid"] for r in main}),policies=len({r["policy_uid"] for r in main}),
                 reports=sum(r["signature"] for r in main),modes=dict(Counter(r["evidence_mode"] for r in main)),
                 lifecycle=sum(r["lifecycle"] for r in pairs),linked=sum(r["linked_pair"] for r in pairs),
                 pilots=sum(a["phase"]=="pilot" and a["status"]=="complete" for a in attempts),
                 attempts=len(attempts),held=sum(a["status"]=="held" for a in attempts),
                 clock_samples=sum(c["observed"] for c in clocks),widest_ns=max(c["width_ns"] for c in clocks),
                 elapsed_s=sum(r["elapsed_s"] for r in logs),estimate_usd=sum(r["estimate_usd"] for r in logs))
    dest.mkdir()
    for name,rows in [("reservations",logs),("clocks",clocks),("attempts",attempts),("pairs",pairs),
                      ("states",details),("counts",totals)]:
        table(dest/(name+".csv"),rows)
    (dest/"closure.json").write_bytes(json.dumps(summary,indent=2,sort_keys=True).encode()+b"\n")
    figure.render(pairs,dest)
    return summary


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=HERE)
    p.add_argument("dest",type=Path)
    opt=p.parse_args()
    print(json.dumps(analyze(opt.root,opt.dest)))
