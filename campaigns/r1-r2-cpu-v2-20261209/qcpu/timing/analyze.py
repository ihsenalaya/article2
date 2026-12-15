"""Offline TQ1 analysis, using the original replay on the pilot data and 9 December reference."""
from pathlib import Path
import csv
import gzip
import io
import json
import math
import sys

from collect import HOSTS, PEERS, PILOT, PHASES, LOAD, bursts, source, require, HERE
from validate import rows, validate, summarize
from bounds import causal_window

HISTORY = HERE.parents[1]/"azure/qualification-20261209/protected-load-20261209T2108Z"
NS = 10**9
MS = 10**6
BUDGETS = (1,2,5,10,25,50)


def save(path, data):
    path.write_text(json.dumps(data,indent=2,allow_nan=False)+"\n")


def stats(values):
    values = sorted(values)
    if not values:
        return None
    return dict(n=len(values),minimum=values[0],maximum=values[-1],
                **{f"p{q}":values[math.ceil(q*len(values)/100)-1] for q in (50,95,99)})


def counts(values):
    return {f"within_{b}ms":sum(0<=v<=b*MS for v in values) for b in BUDGETS}


def analyze_node(root, phase, node):
    stream = rows(root/f"{phase}-{node}.jsonl")
    left,right = stream[0]["begin"],stream[-1]["end_state"]
    data = stream[1:-1]
    require(len(data)>50,"Short monitor")
    spans = [r["end"]-r["m"] for r in data]
    lateness = [max(0,r["m"]-r["due"]) for r in data]
    secs = [r for r in data if "cpu" in r]
    require(all(r["active"]==(LOAD[node] if phase=="load-during" else 0) for r in secs),"Pressure ended")
    ticks = [y-x for x,y in zip(secs[0]["cpu"],secs[-1]["cpu"])]
    busy = 100*(1-(ticks[3]+ticks[4])/sum(ticks))
    deltas = [v for r in secs for v in r["read_deltas_ns"]]
    require(all(r["due"]==data[0]["due"]+r["i"]*20*MS for r in data),"Grid")
    # UTC and RAW readings occurred after m and before end. Enclose the unknown
    # read position rather than treating the two calls as simultaneous.
    def bounds(first,last,k):
        change = last[k]-first[k]
        return [change-last["end"]+first["m"],change-last["m"]+first["end"]]
    steps = [bounds(a,b,"u") for a,b in zip(data,data[1:])]
    jumps = [i+1 for i,(lo,hi) in enumerate(steps) if lo>MS or hi< -MS]
    backwards = sum(y["m"]<=x["m"] for x,y in zip(data,data[1:]))
    elapsed = data[-1]["m"]-data[0]["m"]
    u = bounds(data[0],data[-1],"u")
    raw = bounds(data[0],data[-1],"r")
    sync = all("NTPSynchronized=yes" in x["sync"] for x in (left,right))
    namespace_ok = left["clock_namespace"]==right["clock_namespace"]
    ok = sync and namespace_ok and not jumps and not backwards and min(spans)>=0 and min(deltas)>=0
    return dict(node=node, phase=phase, busy_pct=round(busy,3), sample_count=len(data),
                monitor_start=left["clock"]["monotonic_ns"], monitor_end=right["clock"]["monotonic_ns"],
                elapsed_ns=elapsed,synced=sync,same_clock_namespace=namespace_ok,
                resolution_ns=left["resolution_ns"], consecutive_reads_ns=stats(deltas),
                read_span_ns=stats(spans),read_over_1ms=sum(x>MS for x in spans),
                wake_late_ns=stats(lateness),wake_over_2ms=sum(x>2*MS for x in lateness), missed_slots=sum(x>=20*MS for x in lateness),
                utc_minus_mono_change_ns=u, raw_minus_mono_change_ns=raw,
                raw_minus_mono_ppm=[round(v*1e6/elapsed,4) for v in raw],
                utc_steps_above_1ms=jumps,non_increasing=backwards,stability=ok,
                **{f"read_{b}ms":ok and max(left["resolution_ns"],stats(spans)["p99"],stats(deltas)["p99"])<=b*MS
                   for b in (1,2,10,50)},
                **{f"wake_{b}ms":100*sum(x<=b*MS and x<20*MS for x in lateness)>=99*len(data)
                   for b in (2,10,50)})


def shift(first,last):
    # Difference interval for two remote-minus-pilot offsets.
    return [last[0]-first[1],last[1]-first[0]]


def path_report(phase,node,series,writer):
    widths, clock_offsets, elapsed = [],[],[]
    wall_bounds = []
    attempts = 0
    for segment,src in enumerate(series):
        for row in src:
            attempts += 1
            base = [phase,node,segment,row["burst"],row["sample"]]
            bound = causal_window(row)
            if bound is None:
                writer.writerow(base+[row["status"] if row["status"]!="observed" else "invalid"]+[""]*11)
                continue
            t1,t4 = bound
            t2,t3 = [row[k]["monotonic_ns"] for k in ("t2","t3")]
            u1,u2,u3,u4 = [row[k]["realtime_ns"] for k in ("t1","t2","t3","t4")]
            w = t4-t1
            widths.append(w)
            elapsed.append(t1)
            clock_offsets.append((t2-t4,t2-t1))
            wall_bounds.append((u2-u4,u2-u1))
            writer.writerow(base+["observed",t1,t4,w,(w+1)//2,t2,t2-t4,t2-t1,t3,t3-t4,t3-t1,t3-t2])
    if not widths:
        return dict(node=node,phase=phase,requested=attempts,usable=0,qualified=False)
    span = elapsed[-1]-elapsed[0]
    gate = len(widths)*100>=99*attempts and (not phase.endswith("-during") or span>=120*NS)
    coverage = counts(widths)
    return dict(node=node,phase=phase,requested=attempts,usable=len(widths),span_ns=span,
                widths_ns=stats(widths), first_t2_offset_ns=clock_offsets[0],last_t2_offset_ns=clock_offsets[-1],
                t2_offset_change_ns=shift(clock_offsets[0],clock_offsets[-1]),
                observed_utc_offset_midpoints_ns=stats([(lo+hi)//2 for lo,hi in wall_bounds]),
                coverage=coverage, delivery_and_span=gate,
                **{f"pass_{b}ms":gate and 100*coverage[f"within_{b}ms"]>=99*attempts for b in BUDGETS})


def old_reference():
    data = json.loads((HISTORY/"private-clock-brackets.json").read_bytes())
    summary = summarize(data)
    require(summary==json.loads((HISTORY/"private-clock-summary.json").read_bytes()),"9 December replay")
    return dict(replayed=summary, causal_widths_ns={e["node"]:stats(
        s["t4"]["monotonic_ns"]-s["t1"]["monotonic_ns"] for s in e["samples"] if causal_window(s))
        for e in data["observations"]})


def run(root, out):
    out.mkdir(exist_ok=False)
    audit = validate(root)
    save(out/"validation.json",audit)
    save(out/"december09.json",old_reference())
    local = [analyze_node(root,p,n) for p in PHASES for n in HOSTS]
    save(out/"local.json",local)
    by = {(e["phase"],e["node"]):e for e in local}
    coverage = {}
    for n in HOSTS:
        delta = by["load-during",n]["busy_pct"]-by["idle-during",n]["busy_pct"]
        coverage[n] = dict(load_delta_pp=round(delta,3),load_confirmed=delta>=10)
    path_data = []
    text = io.StringIO(newline="")
    writer = csv.writer(text,lineterminator="\n")
    writer.writerow("phase node segment burst sample status pilot_lo pilot_hi width_ns ceil_half_ns remote_t2 t2_offset_lo t2_offset_hi remote_t3 t3_offset_lo t3_offset_hi remote_service_ns".split())
    for p in PHASES:
        batches = [source(root,p,i)["observations"] for i in range(bursts(p)[0])]
        for j,n in enumerate(PEERS):
            series = [batch[j]["samples"] for batch in batches]
            for sample in (s for group in series for s in group if s["status"]=="observed"):
                for k,host in (("t1",PILOT),("t4",PILOT),("t2",n),("t3",n)):
                    require(by[p,host]["monitor_start"] <= sample[k]["monotonic_ns"] <= by[p,host]["monitor_end"],
                            "Probe outside local monitor")
            path_data.append(path_report(p,n,series,writer))
    with gzip.GzipFile(filename="",mode="wb",fileobj=(out/"events.csv.gz").open("wb"),mtime=0) as f:
        f.write(text.getvalue().encode())
    save(out/"paths.json",path_data)
    save(out/"contrast.json",coverage)


if __name__=="__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
