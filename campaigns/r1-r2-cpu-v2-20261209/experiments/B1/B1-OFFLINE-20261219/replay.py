"""Read the frozen B1 measurements, with no cluster, log collector or workload."""
import argparse
import collections
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import history

HERE = Path(__file__).resolve().parent
REV = "1e3202b351daf5377fd03a89dc07ac765322ab26"
CAMP = "campaigns/r1-r2-cpu-v2-20261209"
SERIES = "B1-R2-20261218-C"
ROOT = f"{CAMP}/experiments/B1/{SERIES}"
PLAN = f"{CAMP}/protocol/{SERIES}/slots.csv"
RATES = (100, 1000, 5000, 10000, 20000, 50000, 100000, 0)
Counter = collections.Counter


def check(ok, where):
    if not ok:
        raise ValueError(where)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_csv(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


def jsonl(data):
    return [json.loads(line) for line in data.splitlines() if line]


def csv_bytes(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode()


class Archive:
    """Read only the referenced blobs. A checkout can substitute for local Git objects."""
    def __init__(self, checkout):
        self.checkout = checkout
        self.consumed = {}
        self.proc = None

    def __enter__(self):
        if not self.checkout:
            self.proc = subprocess.Popen(["git","cat-file","--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        return self

    def __exit__(self, *exc):
        if self.proc:
            self.proc.stdin.close()
            self.proc.stdout.close()
            check(self.proc.wait()==0, "archive reader")

    def get(self, name):
        check(".." not in name.split("/") and "\n" not in name and not name.startswith("/"),name)
        if self.checkout:
            data = (self.checkout/name).read_bytes()
        else:
            self.proc.stdin.write(f"{REV}:{name}\n".encode())
            self.proc.stdin.flush()
            info = self.proc.stdout.readline().split()
            check(len(info)==3 and info[1]==b"blob", "missing "+name)
            data = self.proc.stdout.read(int(info[2]))
            check(self.proc.stdout.read(1)==b"\n",name)
        self.consumed[name]=dict(path=name,bytes=len(data),sha256=digest(data))
        return data


def unique(rows, key):
    index={r[key]:r for r in rows}
    check(len(index)==len(rows),"duplicate "+key)
    return index


def coverage(slots):
    # These row numbers are a comparison index. They do not assign an execution order.
    selected={}
    for s in slots:
        if s["kind"]!="ladder":
            continue
        key=(int(s["rate"]),int(s["repeat"]))
        check(key not in selected, "duplicate rate and repeat")
        selected[key]=s
    rows=[]
    for rate in RATES:
        for i in range(1,6):
            row=selected.get((rate,i),{})
            rows.append(dict(original_cell=f"P{len(rows)+1:02d}",offered_per_s=rate or "unpaced",
                  repetition=i,duration_s=10,nominal_match=bool(row),series_C_position=row.get("position",""),
                  accepted_attempt=row.get("final_slot",""),new_runs=0))
    check(len(rows)==40 and len(set(RATES))==8,"reference design")
    return rows


def inventory(get):
    def report(name):
        return read_csv(get(f"{ROOT}/report/{name}.csv"))
    plan=unique(read_csv(get(PLAN)),"slot")
    final=unique(report("slots"),"position")
    tries=unique(report("tries"),"slot")
    check(set(plan)==set(final)=={f"B1-{i:03d}" for i in range(1,46)},"position roster")
    check(Counter(v["kind"] for v in final.values())==dict(ladder=30,mixed=6,attribution=9),"study groups")
    ledger=jsonl(get(ROOT+"/ledger.jsonl"))
    calibration=jsonl(get(ROOT+"/pilots.jsonl"))
    check(len(calibration)==10 and Counter(x["event"] for x in calibration)==dict(reserved=5,sealed=5)
          and len({x["slot"] for x in calibration})==5 and not {x["slot"] for x in calibration}&set(tries),
          "pilot exclusion")
    activity={}
    for stage in ("reserved","sealed","classified"):
        activity[stage]=unique([r for r in ledger if r["event"]==stage],"slot")
        check(set(activity[stage])==set(tries),"formal ledger "+stage)
    check(len(ledger)==3*len(tries)==138,"formal attempts")
    for pos,row in final.items():
        p=plan[pos]
        check(all(p[a]==row[b] for a,b in (("unit","unit"),("kind","kind"),("version","arm"),
            ("condition","level"),("rate","rate"),("repeat","repeat"))),"design "+pos)
        attempts=[v for v in tries.values() if v["position"]==pos]
        check(len(attempts)==int(row["tries"]) and row["final_class"]=="evaluable" and
              [t["slot"] for t in attempts if t["class"]=="evaluable"]==[row["final_slot"]],"credit "+pos)
    return final,tries,activity,unique(report("attribution"),"position")


def reader(get,slot,seal):
    stem=f"{ROOT}/records/{slot}/"
    sums=get(stem+"SHA256SUMS")
    check(digest(sums)==seal["digest"],"seal "+slot)
    hashes={line.split("  ",1)[1]:line[:64] for line in sums.decode().splitlines()}
    def fetch(name):
        data=get(stem+name)
        check(hashes.get(name)==digest(data),stem+name)
        return data
    return fetch


def generation(rows):
    return [r["status"]["policyGeneration"] for r in rows]


def checked_trace(lines,meta,pod):
    m=meta["meta"]
    check(len(lines)==meta["rows"]==m["pod_rows"] and m["uid"]==pod["uid"]
          and m["unparsed_lines"]==0,"trace metadata")
    cid=pod["container"].split("://")[1]
    check(pod["uid"].replace("-","_") in m["top"],"trace Pod UID")
    threads=Counter()
    for e in lines:
        check(("/sys/fs/cgroup"+e["cg"]).startswith(m["top"]+"/") and cid in e["cg"]
              and e["pid"]>0 and e["tid"]>0 and e["sc"] in ("open","openat","openat2"),"trace identity")
        threads[(e["pid"],e["tid"],e["comm"],e["sc"])]+=1
    return threads


def load_result(raw):
    result=json.loads(raw.splitlines()[-1])
    check(result["rategen"]==1 and result["attempted"]>=0 and result["seconds"]==10
          and result["failed"]==0 and result["elapsed_ns"]>0,"generator receipt")
    return result


def attribute(read,plan,slot,pod,t,released,threads):
    level=plan["condition"]
    sid=slot["position"]
    lines=jsonl(read("trace-trace.jsonl"))
    meta=json.loads(read("trace-trace-meta.json"))
    hist=checked_trace(lines,meta,pod)
    for (pid,tid,comm,sc),n in sorted(hist.items()):
        threads.append(dict(position=sid,condition=level,uid=pod["uid"],pid=pid,tid=tid,comm=comm,
                            syscall=sc,records=n))
    fixture=json.loads(read("fixture.json"))
    target=fixture["spec"]["containers"][0]["command"][-4]
    check(target==("-" if level=="A1" else "/etc/hostname"),"fixture "+sid)
    ops=jsonl(read("ops.jsonl"))
    trigger=[r for r in ops if r.get("label")=="trigger" and r["rc"]==0]
    outside=[r for r in ops if r["kind"]=="gate" and r["created"]["created"]]
    check((len(trigger),len(outside))==((0,1) if level=="A3" else (1,0)),"gate "+sid)
    result=load_result(read("cmd-load.out"))
    attempts=0 if target=="-" else result["attempted"]
    counts=Counter(e["comm"] for e in lines)
    check(counts["rategen"]==attempts and result["attempted"]==1000,"configured generator")
    before,settled=[json.loads(read("counters-"+k+".json")) for k in ("start","settled")]
    check(before["boot"]==settled["boot"] and before["mono"]<settled["mono"],"worker clock")
    generated=settled["generated"]-before["generated"]
    def opens(report):
        return sum(report["status"]["behavior"].get(k,0) for k in ("fileOpenAllowed","fileOpenDenied"))
    total=opens(t[-1])
    values=dict(iterations=result["attempted"],opens_attempted=attempts,counted_opens=total,
                counted_off_target=total-attempts,counted_opens_during_report=opens(t[0]),
                node_generated=generated,node_generated_minus_trace=generated-len(lines),
                trace_total=len(lines),trace_generator=counts["rategen"],trace_off_target=len(lines)-counts["rategen"])
    check(released["slot"]==plan["name"] and released["level"]==level and
          all(int(released[k])==v for k,v in values.items()),"attribution totals "+sid)
    return dict(position=sid,condition=level,repeat=plan["repeat"],pod_uid=pod["uid"],
                trigger="host" if outside else "pod",**values,
                runtime_rows=counts["runc:[2:INIT]"],touch_rows=counts["touch"],
                counter_duration_ns=settled["mono"]-before["mono"],
                trace_span_ns=max(x["t"] for x in lines)-min(x["t"] for x in lines),
                pathname_recorded=all(bool(e.get("path")) for e in lines))


def earlier_material(get, runs):
    stem="artifacts/experiments/observation-completeness"
    out=[]
    for reason in ("GATE","LINGER","STABLE-READ","YAML-QUOTE"):
        name=f"b1-event-loss-PRE-{reason}-FIX-discarded.jsonl"
        for i,v in enumerate(jsonl(get(stem+"/discarded-runs/"+name)),1):
            out.append(dict(file=name,line=i,source_status=v.get("outcome"),retained=False,
                            attempted=v.get("attempted"),observed=v.get("observed_in_evidence"),
                            archived_gap=v.get("gap")))
    check(len(out)==11,"discard register")
    b2=jsonl(get(stem+"/raw/b2-altpath-coverage.jsonl"))
    ref={(v["git_commit"],v["baseline_counters"]["fileOpenDenied"],v["baseline_counters"]["execDenied"],
          v["baseline_total_events"]) for v in b2}
    check(len(ref)==1,"B2 reference")
    revision,opens,execs,total=ref.pop()
    check(total==opens+execs and {r["git_commit"] for r in runs}=={revision},"baseline revision")
    refrow=dict(archive="B2",revision=revision,rows_citing_baseline=len(b2),baseline_patterns=1,
                fileOpenDenied=opens,execDenied=execs,total=total,credit_to_B1=0)
    lines=get(stem+"/summary.md").decode().split("## B2")[0].splitlines()
    displayed=[[t.strip() for t in s.split("|")[1:-1]] for s in lines if s.startswith("| ") and s[2].isdigit()]
    check(len(displayed)==len(runs),"summary rows")
    for row,fields in zip(runs,displayed):
        check([int(s.replace(",","")) for s in fields[:4]]==[int(row[k]) for k in (
            "rate_per_sec","attempted","observed_in_evidence","archived_gap")],"published historical totals")
        row["summary_node_DropCount"]=int(fields[-1])
    return dict(excluded_history=out,baseline_context=[refrow])


def replay(get):
    tables=history.analyze(get)
    tables.update(earlier_material(get,tables["historical_runs"]))
    final,tries,ledger,published=inventory(get)
    check(len(published)==9,"published controls")
    tables["plan40"]=coverage(list(final.values()))
    attr,threads,audit=[],[],[]
    for name,row in sorted(tries.items()):
        read=reader(get,name,ledger["sealed"][name])
        sid=row["position"]
        expected=final[sid]
        config=json.loads(read("slot.json"))
        reserved=ledger["reserved"][name]
        classified=ledger["classified"][name]
        check(config["series"]==SERIES and config["slot"]==name and config["name"]==reserved["name"]
              and config["trial"]==reserved["trial"] and config["pod"]==int(sid[-3:])
              and config["kind"]==expected["kind"] and config["condition"]==expected["level"]
              and int(config["rate"])==int(expected["rate"]) and config["repeat"]==expected["repeat"]
              and config["version"]==expected["arm"] and str(config["attempt"])==row["attempt"]
              and row["class"]==classified["class"] and row["reason"]==classified["reason"],"attempt "+name)
        pod=json.loads(read("pod-before.json"))
        check(pod==json.loads(read("pod-after.json")) and pod["running"] and not pod["restarts"],"pod "+name)
        phases=("during","after") if config["kind"]=="attribution" else ("before","during","after")
        t=[json.loads(read("T-"+phase+".json")) for phase in phases]
        check(all(entry["status"]["podUID"]==pod["uid"] for entry in t),"T identity "+name)
        generations=generation(t)
        keep=name==expected["final_slot"]
        check(not keep or len(set(generations))==1,"generation drift "+name)
        if config["kind"]=="ladder":
            result=load_result(read("cmd-01.out"))
            check(result["rate"]==config["rate"],"load rate "+name)
        if config["kind"]=="attribution" and keep:
            attr.append(attribute(read,config,row,pod,t,published[sid],threads))
        audit.append(dict(position=sid,attempt=name,arm=config["version"],kind=config["kind"],
                     level=config["condition"],repeat=config["repeat"],pod_uid=pod["uid"],
                     generations="/".join(map(str,generations)),status=row["class"],reason=row["reason"],
                     retained=keep))
    check(len(unique(audit,"pod_uid"))==46 and len(attr)==9 and
          Counter(r["condition"] for r in attr)==dict(A1=3,A2=3,A3=3),"independent records")
    tables.update(attempts=audit,attribution=attr,threads=threads)
    covered=[r for r in tables["plan40"] if r["nominal_match"]]
    summary=dict(physical_attempts=len(audit),retained=sum(r["retained"] for r in audit),
                 other_attempts=[r["attempt"] for r in audit if not r["retained"]],excluded_pilots=5,
                 by_kind=dict(Counter(r["kind"] for r in audit if r["retained"])),
                 reference_slots=len(tables["plan40"]),same_rate_and_repeat=len(covered),
                 without_nominal_match=len(tables["plan40"])-len(covered),new_trials=0,
                 historical_excess=[r["excess_observed_minus_attempted"] for r in tables["historical_runs"]],
                 historical_loss_evaluable=sum(bool(r["drop_fraction_evaluable"]) for r in tables["historical_runs"]),
                 historical_26_fully_attributed=False,trace_rows=sum(r["trace_total"] for r in attr),
                 controls={c:{k:[r[k] for r in sorted(attr,key=lambda v:int(v["repeat"])) if r["condition"]==c]
                        for k in ("counted_off_target","trace_off_target","node_generated_minus_trace")}
                           for c in ("A1","A2","A3")})
    outputs={k+".csv":csv_bytes(rows) for k,rows in tables.items()}
    outputs["summary.json"]=(json.dumps(summary,indent=2,sort_keys=True)+"\n").encode()
    return outputs


def run(checkout=None,output=None):
    with Archive(checkout) as arc:
        files=replay(arc.get)
        files["inputs.csv"]=csv_bytes([arc.consumed[k] for k in sorted(arc.consumed)])
    if output:
        output.mkdir(parents=True,exist_ok=False)
        for k,v in files.items():
            (output/k).write_bytes(v)
    else:
        saved=HERE/"results"
        check(set(files)=={p.name for p in saved.iterdir() if p.suffix in (".csv",".json")},"result inventory")
        for k,v in files.items():
            check((saved/k).read_bytes()==v,"modified table "+k)
    print(len(arc.consumed),"input files and",len(files),"outputs", "written" if output else "verified byte for byte")
    print(json.dumps(json.loads(files["summary.json"]),sort_keys=True))


if __name__=="__main__":
    opts=argparse.ArgumentParser(description=__doc__)
    opts.add_argument("--checkout",type=Path,help="Repository root containing the frozen input files")
    opts.add_argument("--write",type=Path,help="Create a new output directory instead of verifying")
    args=opts.parse_args()
    run(args.checkout,args.write)
