"""Reconcile D1 provenance and ordinary Pod identities offline. Standard library only."""
import argparse
import collections
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess

HERE=Path(__file__).resolve().parent
REV="58580e00f2810fcf4a3657b6cdac1ab322d883c4"
CAMP="campaigns/r1-r2-cpu-v2-20261209/"
D1="artifacts/experiments/pod-recreation/"
PILOT=CAMP+"azure/qualification-20261209/recreation-20261209T1808Z/"
E4=CAMP+"experiments/E4/E4-ID-20261219/"
S=CAMP+"experiments/S/S00-R4-20261216-H/"
SLOTS=CAMP+"protocol/S00-R4-20261216-H/slots.csv"
A,B="runtimeguard-worker-a","runtimeguard-worker-b"
TOOLS=("runtimeguard","tetragon")
STEPS=("original","same-worker","other-worker")


def check(ok,what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def roster():
    paths=[D1+"raw/d1-pod-recreation.jsonl",D1+"processed/d1-pod-recreation-per-rep.csv",
           CAMP+"historical/d1-summary.csv",PILOT+"final-power-state.json",
           SLOTS,S+"images.json",S+"leaf.json",E4+"images.json",E4+"SHA256SUMS"]
    for tool in TOOLS:
        prefix=PILOT+tool+"/qualification/"
        paths.append(prefix+"recreation-observations.json")
        for stage in STEPS:
            paths.extend(prefix+stage+"-"+key+".json" for key in ("identity","host-cgroup"))
    paths.extend(S+f"records/SR4-{k:03d}/agent-before.json" for k in range(1,121))
    paths.extend(E4+"results/"+t+".csv" for t in ("pairs","states","agreement","groups","verdicts"))
    return sorted(paths)


def read_inputs(root):
    paths=roster()
    if root is not None:
        return {p:(root/p).read_bytes() for p in paths}
    # All file names are fixed by the public roster. No workspace data are read.
    raw=subprocess.check_output(["git","cat-file","--batch"],cwd=HERE,
         input="".join(REV+":"+p+"\n" for p in paths).encode("ascii"))
    f=io.BytesIO(raw)
    result={}
    for path in paths:
        h=f.readline().split()
        check(len(h)==3 and h[1]==b"blob","missing input "+path)
        blob=f.read(int(h[2]))
        check(len(blob)==int(h[2]) and f.read(1)==b"\n","invalid input "+path)
        result[path]=blob
    check(not f.read(),"unexpected objects")
    return result


def rows(data,path):
    return list(csv.DictReader(io.StringIO(data[path].decode("utf-8-sig"))))


def historic(data):
    raw=[json.loads(line) for line in data[D1+"raw/d1-pod-recreation.jsonl"].splitlines()]
    saved=rows(data,D1+"processed/d1-pod-recreation-per-rep.csv")
    summary,=rows(data,CAMP+"historical/d1-summary.csv")
    check(len(raw)==len(saved)==int(summary["n"])==10,"historical count")
    indexed={s["pod_name"]:s for s in saved}
    check(len(indexed)==10 and {r["pod_name"] for r in raw}==set(indexed),"historical roster")
    check(len({r[k] for r in raw for k in ("uid_a","uid_b")})==20,"duplicate historical UID")
    out=[]
    for r in raw:
        v=indexed[r["pod_name"]]
        check(all(str(r[k])==v[k] for k in v),"raw and processed D1 disagree")
        check(r["uid_changed"]==(r["uid_a"]!=r["uid_b"]),"historical UID flag")
        out.append(dict(pod=r["pod_name"],first_uid=r["uid_a"],second_uid=r["uid_b"],
                        uid_changed=r["uid_changed"],source="historical audit",revised_credit=0))
    check(sum(r["uid_changed"] for r in out)==int(summary["n_uid_changed"]),"UID total")
    return out


def pilot(data):
    power=json.loads(data[PILOT+"final-power-state.json"])
    check(len(power)==4 and {r["name"] for r in power}=={A,B,"runtimeguard-pilot","runtimeguard-control-plane"}
          and all(r["power"]=="VM deallocated" for r in power),"pilot closure")
    states=[]
    transitions=[]
    for tool in TOOLS:
        prefix=PILOT+tool+"/qualification/"
        summary=json.loads(data[prefix+"recreation-observations.json"])
        check(set(summary)==set(STEPS),"pilot scope")
        series=[]
        for stage,node in zip(STEPS,(A,A,B)):
            base=prefix+stage+"-"
            identity=json.loads(data[base+"identity.json"])
            host=json.loads(data[base+"host-cgroup.json"])
            check(identity["exit_code"]==host["exit_code"]==0,"pilot receipt")
            pod=json.loads(identity["stdout"])
            c,=pod["containers"]
            path,inode=host["stdout"].splitlines()
            r=summary[stage]
            check(pod["node"]==node==r["worker"] and pod["uid"]==r["uid"],"pilot Pod identity")
            check(c["ready"] and c["containerID"]=="containerd://"+r["container_id"],"runtime identity")
            check(r["cgroup"]==path and int(inode)==r["cgroup_id"]>0 and
                  pod["uid"].replace("-","_") in path and r["container_id"] in path,"local identity")
            if tool=="runtimeguard":
                check(r["policy"]["bound_pod_uid"]==pod["uid"],"archived policy binding")
            series.append(dict(tool=tool,stage=stage,name=pod["name"],namespace=pod["namespace"],
                          uid=pod["uid"],worker=node,container_id=c["containerID"],image_id=c["imageID"],
                          cgroup_id=int(inode)))
        check(len({(v["name"],v["namespace"]) for v in series})==1,"name continuity")
        for a,b in zip(series,series[1:]):
            check((a["worker"],a["cgroup_id"])!=(b["worker"],b["cgroup_id"]),"replacement cgroup")
            transitions.append(dict(tool=tool,placement=b["stage"],pod=a["name"],first_uid=a["uid"],
                second_uid=b["uid"],first_worker=a["worker"],second_worker=b["worker"],
                first_cgroup=a["cgroup_id"],second_cgroup=b["cgroup_id"],revised_credit=0))
        states.extend(series)
    check(len({s["uid"] for s in states})==len({s["container_id"] for s in states})==6,"pilot identities")
    check(len({s["image_id"] for s in states})==1,"pilot application image")
    return states,transitions


def versions(data):
    slots=rows(data,SLOTS)
    check(len(slots)==120 and {r["slot"] for r in slots}=={f"SR4-{i:03d}" for i in range(1,121)},"S roster")
    declared=json.loads(data[S+"images.json"])
    expected={"baseline":json.loads(data[S+"leaf.json"])["digest"],"revision":declared["revision-agent"]}
    counts=collections.Counter()
    for r in slots:
        a=json.loads(data[S+"records/"+r["slot"]+"/agent-before.json"])
        check(a["ready"] and a["image"]==expected[r["version"]],"S agent "+r["slot"])
        counts[r["version"]]+=1
    check(counts=={"baseline":60,"revision":60},"S versions")
    other=json.loads(data[E4+"images.json"])["agent"]
    return [dict(study="S",version=v,starts=counts[v],agent_image=expected[v],
                 same_image_as_e4=other==expected[v]) for v in sorted(expected)]


def e4_context(data):
    sums={name:h for h,name in (r.split("  ",1) for r in data[E4+"SHA256SUMS"].decode().splitlines())}
    def table(name):
        p="results/"+name+".csv"
        check(digest(data[E4+p])==sums[p],"E4 manifest "+name)
        return rows(data,E4+p)
    pairs,states,audit,groups,verdicts=map(table,("pairs","states","agreement","groups","verdicts"))
    main=[r for r in states if r["phase"]=="study"]
    by={(r["attempt"],r["name"],r["side"]):r for r in main}
    combined={(r["attempt"],r["kind"],r["rep"]):r for r in audit}
    check(len(main)==len(by)==160 and len(pairs)==len(audit)==len(combined)==80,"E4 coverage")
    keys={(r["kind"],int(r["rep"])) for r in pairs}
    check(keys=={(k,i) for k in ("same","move","restart","extra") for i in range(1,21)},"E4 roster")
    report=[]
    for pair in pairs:
        attempt,name,kind,rep=[pair[k] for k in ("attempt","name","kind","rep")]
        a,b=[by[attempt,name,side] for side in ("first","second")]
        check(a["uid"]==pair["first_uid"] and b["uid"]==pair["second_uid"],"E4 pair UID")
        check(a["kind"]==b["kind"]==kind and int(rep)==int(name[-2:]),"E4 pair labels")
        check((a["uid"]!=b["uid"])==(kind in ("same","move")) and (a["node"]!=b["node"])==(kind=="move"),
              "E4 lifecycle")
        check(all(s["report_identity"]==s["signature"]==s["report_generation"]=="True" for s in (a,b)),
              "archived report checks")
        ok=a["linked"]==b["linked"]=="True" and pair["new_report"]=="True"
        check(str(ok)==pair["linked_pair"]==combined[attempt,kind,rep]["combined"],"E4 linkage")
        report.append(dict(condition=kind,rep=rep,attempt=attempt,first_uid=a["uid"],second_uid=b["uid"],
            before_link=a["linked"],after_link=b["linked"],linked_pair=ok,
            pilot_linkage_pass=pair["pilot_linkage_pass"],revised_d1_credit=0))
    for group in groups:
        subset=[s for s in main if (s["kind"],s["side"])==(group["kind"],group["side"])]
        check(len(subset)==int(group["states"])==20 and
              sum(s["linked"]=="True" for s in subset)==int(group["linked"]),"E4 group")
    features=("kind","side","mode","policy_decision","verification_status","verification_reason",
              "authorization","conformance","linked","signed_hashes","generation","report_generation_value")
    observed=collections.Counter(tuple(s[f] for f in features) for s in main)
    check(observed=={tuple(r[f] for f in features):int(r["n"]) for r in verdicts},"E4 table")
    return report


def csv_bytes(items):
    output=io.StringIO()
    writer=csv.DictWriter(output,list(items[0]),lineterminator="\n")
    writer.writeheader()
    writer.writerows(items)
    return output.getvalue().encode()


def analyze(data):
    old=historic(data)
    pods,changes=pilot(data)
    agents=versions(data)
    e4=e4_context(data)
    summary=dict(input_revision=REV,historical_uid_pairs=len(old),pilot_pods=len(pods),
        pilot_transitions=len(changes),S_starts=sum(r["starts"] for r in agents),
        E4_ID_pairs=len(e4),E4_ID_linked=sum(i["linked_pair"] for i in e4),
        E4_ID_unlinked_both=sum(i["before_link"]==i["after_link"]=="False" for i in e4),
        revised_D1_credited_from_archives=0)
    files={k+".csv":csv_bytes(v) for k,v in (("historical",old),("pilot_pods",pods),
           ("pilot_transitions",changes),("agent_versions",agents),("E4_identity",e4),
           ("inputs",[dict(path=p,sha256=digest(data[p])) for p in sorted(data)]))}
    files["summary.json"]=(json.dumps(summary,indent=2,sort_keys=True)+"\n").encode()
    return files


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--checkout",type=Path,help="read the indexed input files from this local checkout")
    cli.add_argument("--write",type=Path,help="write to a new directory instead of checking supplied results")
    opt=cli.parse_args()
    outputs=analyze(read_inputs(opt.checkout))
    if opt.write:
        opt.write.mkdir(parents=True)
        for k,b in outputs.items():
            (opt.write/k).write_bytes(b)
    else:
        saved={p.name:p.read_bytes() for p in (HERE/"archive").iterdir() if p.is_file()}
        check(outputs==saved,"different output bytes or file list")
    print(outputs["summary.json"].decode(),len(outputs),"files")
