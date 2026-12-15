"""Derive path and local budgets. No best-sample substitution."""
from datetime import datetime
import csv
import json
from pathlib import Path
import sys
from analyze import HOSTS, PHASES, PEERS, HERE, MS, NS, stats, rows, require, save, shift

def write_csv(out, data):
    with out.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(data[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(data)


def report(root, out, meta):
    local = json.loads((out/"local.json").read_bytes())
    paths = json.loads((out/"paths.json").read_bytes())
    contrast = json.loads((out/"contrast.json").read_bytes())
    m = {(e["phase"],e["node"]):e for e in local}
    contrasts = all(x["load_confirmed"] for x in contrast.values())
    monitors = []
    for x in local:
        monitors.append(dict(node=x["node"],phase=x["phase"],cpu_busy_pct=x["busy_pct"],
                observations=x["sample_count"],resolution_ns=x["resolution_ns"],
                p99_consecutive_ns=x["consecutive_reads_ns"]["p99"],
                p99_span_ns=x["read_span_ns"]["p99"],max_span_ns=x["read_span_ns"]["maximum"],
                p99_late_ns=x["wake_late_ns"]["p99"],max_late_ns=x["wake_late_ns"]["maximum"],
                missed_slots=x["missed_slots"],stability=x["stability"],read_1ms=x["read_1ms"],
                wake_2ms=x["wake_2ms"],wake_10ms=x["wake_10ms"],wake_50ms=x["wake_50ms"]))
    write_csv(out/"local.csv", monitors)
    path_table=[]
    for p in paths:
        phase,n = p["phase"],p["node"]
        good = all(m[phase,k]["stability"] for k in (n,HOSTS[0]))
        if phase=="load-during":
            good &= contrasts
        width = p.get("widths_ns",{})
        path_table.append(dict(phase=phase,peer=n,requested=p["requested"],usable=p["usable"],
                **{k+"_ns":width.get(k) for k in ("p50","p95","p99","maximum")},
                **{f"over_or_missing_{b}ms":p["requested"]-p.get("coverage",{}).get(f"within_{b}ms",0)
                    for b in (1,2,5,10,25,50)},
                **{f"qualified_{b}ms":good and p.get(f"pass_{b}ms",False) for b in (1,2,5,10,25,50)}))
    write_csv(out/"paths.csv",path_table)
    clocks={}
    for n in HOSTS:
        files=[rows(root/f"{phase}-{n}.jsonl") for phase in PHASES]
        times = [r for f in files for r in f[1:-1]]
        a,b = times[0],times[-1]
        span=b["m"]-a["m"]
        utc_change=(b["u"]-a["u"])-span
        raw_change=(b["r"]-a["r"])-span
        require(all(f[0]["begin"]["clock_namespace"]==files[0][0]["begin"]["clock_namespace"] for f in files),
                "Time namespace changed")
        gaps=[y[1]["m"]-x[-2]["m"] for x,y in zip(files,files[1:])]
        require(min(gaps)>0,"Overlapping local monitors")
        tracking = rows(meta/"tracking"/(n+".jsonl"))
        usable = [e for e in tracking if e["exit"]==0 and len(e["tracking"])==12]
        system = [abs(float(e["tracking"][2])) for e in usable]
        # Chrony's estimate is diagnostic only and never used to narrow a causal bound.
        chrony = dict(observations=len(tracking),usable=len(usable),
                      normal=sum(e["tracking"][-1]=="Normal" for e in usable),
                      absolute_system_offset_s=stats(system),
                      root_dispersion_s=stats([float(e["tracking"][9]) for e in usable]))
        clocks[n]=dict(elapsed_ns=span,utc_minus_mono_change_ns=utc_change,
            utc_minus_mono_change_bounds_ns=[utc_change-(b["end"]-b["m"]),utc_change+a["end"]-a["m"]],
            raw_minus_mono_change_ns=raw_change,raw_minus_mono_ppm=round(raw_change*1e6/span,5),
            gaps_ns=gaps,chrony=chrony)
        if n in PEERS:
            subset = [p for p in paths if p["node"]==n]
            if subset[0]["usable"] and subset[-1]["usable"]:
                clocks[n]["remote_t2_offset_change_bounds_ns"]=shift(
                    subset[0]["first_t2_offset_ns"],subset[-1]["last_t2_offset_ns"])
    save(out/"stability.json",clocks)
    summary = dict(requested=sum(p["requested"] for p in paths),usable=sum(p["usable"] for p in paths),
                   local_samples=sum(x["sample_count"] for x in local),load_confirmed=contrasts,
                   local_read_over_1ms=sum(x["read_over_1ms"] for x in local),
                   wake_over_2ms=sum(x["wake_over_2ms"] for x in local),
                   missed_slots=sum(x["missed_slots"] for x in local),
                   phases=len(PHASES), formal_repetitions=0)
    for b in (1,2,5,10,25,50):
        key = f"qualified_{b}ms"
        summary[key] = dict(passing_paths=sum(r[key] for r in path_table),total_paths=len(path_table),
                           over_or_missing=sum(r[f"over_or_missing_{b}ms"] for r in path_table))
    power=json.loads((meta/"power.json").read_bytes())
    require(len(power)==4 and {v["vm"] for v in power}==set(HOSTS),"Release inventory")
    rates=json.loads((HERE.parents[1]/"azure/preflight-20261209T110802Z/cost-scope.json").read_bytes())["rates"]
    starts={}
    for line in (meta/"start.log").read_text().splitlines():
        stamp,action,name=line.split()
        if action=="starting":
            starts[name]=datetime.fromisoformat(stamp)
    cost=0
    for v in power:
        n=v["vm"]
        seconds=(datetime.fromisoformat(v["utc"])-starts[n]).total_seconds()
        require(v["state"]==["PowerState/deallocated"] and 0<seconds<1800,"Unverified release")
        size="Standard_D8s_v7" if "worker" in n else "Standard_D4s_v7"
        cost+=rates[size]["usd_per_hour"]*seconds/3600
    summary.update(released=len(power),illustrative_compute_usd=round(cost,4))
    save(out/"summary.json",summary)


if __name__=="__main__":
    report(*map(Path,sys.argv[1:]))
