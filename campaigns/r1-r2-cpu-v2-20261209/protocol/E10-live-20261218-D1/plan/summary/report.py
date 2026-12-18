"""Read-only aggregation for the public D1 paired cost and valid-session views.
Run with Python 3.11+. Only explicit, self-contained public exports are read.
"""
from pathlib import Path
import argparse
import csv
import hashlib
import io
import json
import math
import random
import statistics
import sys
import tempfile
from collections import defaultdict

from figures import plots

DESIGN=Path(__file__).resolve().parents[1]/"frozen.json"
PIN="7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c"
PUBLIC={"arms.jsonl","manifest.json","statistics.json"}
ENDPOINTS={
    "classification_ns":("Document classification","document"),
    "release_ns":("Key release","batch"),
    "completion_ns":("Controller completion","batch"),
    "unwrap_decrypt_ns":("Key unwrap and decryption","batch"),
    "consume_ns":("Guest consumption","batch"),
}
EXPECTED_TIMING=dict(controller="CLOCK_MONOTONIC",guest="CLOCK_MONOTONIC",unit="ns",
    interhost_subtraction=False,clock_resolution_ns=None,absolute_error_bound_ns=None,
    completion="controller release start through observation of the completed delivery task",
    release="controller broker call including recipient proof",classification="guest sequential classification per document")

def check(x,why):
    if not x:
        raise ValueError(why)

def entire(x,lo=1,hi=2**63-1):
    check(type(x) is int and lo<=x<=hi,"unexpected integer or out-of-range value")
    return x

def packed(x):
    return json.dumps(x,sort_keys=True,allow_nan=False,separators=(",",":")).encode()+b"\n"

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

def checksum_map(files):
    return "".join(sha(files[key])+"  "+key+"\n" for key in sorted(files)).encode()

def canonical(raw):
    obj=json.loads(raw)
    check(packed(obj)==raw,"noncanonical or duplicate JSON fields")
    return obj

def expected():
    raw=DESIGN.read_bytes()
    check(sha(raw)==PIN,"frozen allocation changed")
    result={"pilot":[],"main":[],"valid":[]}
    for s in json.loads(raw)["slots"]:
        if s["phase"] in ("pilot","main"):
            result[s["phase"]].append({k:s[k] for k in ("slot","rep","lot","arm","position")})
        if s.get("case")=="valid":
            result["valid"].extend(dict(slot=s["slot"]+f"-L-{i:02}",rep=s["rep"],lot=i,
                                        arm="guard",position=0) for i in range(1,11))
    check([len(result[k]) for k in ("pilot","main","valid")]==[4,60,100],"wrong allocation")
    return result

def load_public(path,plans):
    check(not path.is_symlink() and path.is_dir() and {p.name for p in path.iterdir()}==PUBLIC|{"SHA256SUMS"},
          "explicit D1 public directories only")
    for p in path.iterdir():
        check(p.is_file() and not p.is_symlink() and p.stat().st_size<=2_000_000,"indirect or oversized export")
    blobs={f:(path/f).read_bytes() for f in PUBLIC}
    hashes=checksum_map(blobs)
    check(hashes==(path/"SHA256SUMS").read_bytes(),"checksum mismatch")
    m=canonical(blobs["manifest.json"])
    check(set(m)=={"schema","phase","private_commitments","timing","design_sha256"} and
          m["schema"]=="RuntimeGuard/E10/cost-public/v1" and m["design_sha256"]==PIN and
          packed(m["timing"])==packed(EXPECTED_TIMING),"wrong study or clock schema")
    phase=m["phase"]
    check(phase in plans,"unknown phase")
    commitments=m["private_commitments"]
    check(type(commitments) is list and len(set(commitments))==len(commitments)>0 and
          all(type(v) is str and len(v)==64 and all(t in "0123456789abcdef" for t in v) for v in commitments),
          "malformed private commitments")
    rows=[canonical(line) for line in blobs["arms.jsonl"].splitlines(keepends=True)]
    verify_rows(phase,rows,plans[phase],len(commitments))
    declared=canonical(blobs["statistics.json"])
    check(declared["phase"]==phase and declared["classifications"]==len(rows)*10 and
          declared["key_deliveries"]==len(rows) and declared["hardware_qualification"] is False and
          declared["complete_inventory"] is (len(rows)==len(plans[phase])),"wrong public inventory")
    if phase=="valid":
        check(declared["valid_sessions"]==len(commitments) and declared["target_valid_sessions"]==10
              and declared["classification_mean_ns"]==statistics.mean(x["elapsed_ns"] for r in rows for x in r["documents"]),
              "wrong positive inventory")
    else:
        check(declared["document_pairs"]==len(rows)*5 and declared["target_pairs"]==len(plans[phase])*5
              and declared["contrast"]=="guard minus control","wrong paired inventory")
    return dict(phase=phase,rows=rows,commits=commitments,source=sha(hashes),declared=declared)

def verify_rows(phase,rows,plan,ncycles):
    check(0<len(rows)<=len(plan) and len(rows)%(10 if phase=="valid" else 2)==0,"incomplete cycle or orphan arm")
    cycle=0
    used=set()
    for r,s in zip(rows,plan):
        check(set(r)==set("slot rep lot position cycle arm valid authorized_and_compliant delivered decrypted "
             "signature_verified release_ns completion_ns unwrap_decrypt_ns consume_ns documents".split()) and
             packed({k:r[k] for k in s})==packed(s),"substituted slot or arm")
        check(all(r[k] is True for k in ("valid","authorized_and_compliant","delivered","decrypted")) and
              r["signature_verified"] is (s["arm"]=="guard"),"unexpected decision or delivery")
        nxt=entire(r["cycle"])
        if phase=="valid":
            check(nxt==s["rep"],"wrong session")
        elif nxt!=cycle:
            check(nxt==cycle+1 and s["position"]==0,"split pair or cycle gap")
            used.clear()
        if phase!="valid" and not s["position"]:
            check(s["lot"] not in used,"repeated lot within a cycle")
            used.add(s["lot"])
        cycle=nxt
        check(len(r["documents"])==10 and entire(r["release_ns"])<=entire(r["completion_ns"]),"bad controller span")
        elapsed=0
        for i,x in enumerate(r["documents"],1):
            check(set(x)=={"index","input_tokens","generated_tokens","elapsed_ns","token_id"},"wrong document schema")
            entire(x["index"],i,i)
            entire(x["generated_tokens"],1,1)
            entire(x["input_tokens"],1,4095)
            entire(x["token_id"],32,34)
            elapsed+=entire(x["elapsed_ns"])
        check(elapsed+entire(r["unwrap_decrypt_ns"])<=entire(r["consume_ns"]),"bad guest span")
    check(cycle==ncycles,"wrong number of commitments")

def mean(v):
    return statistics.mean(v)

def units(phase,rows):
    pairs=[]
    for a,b in zip(rows[::2],rows[1::2]):
        g,t=(a,b) if a["arm"]=="guard" else (b,a)
        check(g["lot"]==t["lot"] and g["rep"]==t["rep"] and g["cycle"]==t["cycle"],"split pair")
        def add(key,x,y,doc="",discordant=""):
            pairs.append(dict(phase=phase,metric=key,unit=ENDPOINTS[key][1],lot=g["lot"],repeat=g["rep"],
                              cycle=g["cycle"],first=a["arm"],document=doc,control_ns=y,guard_ns=x,
                              delta_ns=x-y,discordant=discordant))
        for x,y in zip(g["documents"],t["documents"]):
            check(x["input_tokens"]==y["input_tokens"],"unmatched token counts")
            add("classification_ns",x["elapsed_ns"],y["elapsed_ns"],x["index"],int(x["token_id"]!=y["token_id"]))
        for key in list(ENDPOINTS)[1:]:
            add(key,g[key],t[key])
    return pairs

def interval(group,key):
    # For each draw the same ten sampled lot indices apply across all endpoints.
    n=30 if key=="classification_ns" else 3
    check(set(group)==set(range(1,11)) and all(len(g)==n for g in group.values()),"incomplete main lot")
    effects=[mean(x["delta_ns"] for x in group[i]) for i in range(1,11)]
    rng=random.Random(60001)
    draws=sorted(sum(rng.choices(effects,k=10))/10 for _ in range(10000))
    return draws[249],draws[9749]

def effects(phase,pairs,full,declared):
    aggregate=[]
    by_lot=[]
    discordant=sum(x["discordant"] for x in pairs if x["metric"]=="classification_ns")
    check(declared["discordant_outputs"]==discordant,"wrong discordance count")
    for k,(label,unit) in ENDPOINTS.items():
        subset=[x for x in pairs if x["metric"]==k]
        group=defaultdict(list)
        for x in subset:
            group[x["lot"]].append(x)
        def describe(block):
            return dict(phase=phase,metric=k,endpoint=label,unit=unit,pairs=len(block),
                        control_ns=mean(x["control_ns"] for x in block),guard_ns=mean(x["guard_ns"] for x in block),
                        delta_ns=mean(x["delta_ns"] for x in block))
        for i,block in sorted(group.items()):
            by_lot.append(dict(lot=i,**describe(block)))
        entry=describe(subset)
        old=declared["effects"][k]
        check(old["pairs"]==entry["pairs"] and old["reference_ns"]==entry["control_ns"] and
              math.isclose(old["mean_ns"],entry["delta_ns"],rel_tol=1e-12,abs_tol=1e-6),"public effects disagree")
        infer=phase=="main" and full
        if infer:
            lo,hi=interval(group,k)
            width=(hi-lo)/(2*entry["control_ns"])
            check(old["ci95_ns"]==[lo,hi] and old["relative_half_width"]==width and
                  old["clusters"]==10 and old["draws"]==10000 and old["seed"]==60001,"bootstrap mismatch")
            entry.update(lower_ns=lo,upper_ns=hi,relative_half_width=width,precision_target_met=width<=.01)
        else:
            check("ci95_ns" not in old and "relative_half_width" not in old,"unsupported interval")
        aggregate.append(entry)
    return aggregate,by_lot,discordant

def aggregate(paths):
    plans=expected()
    grouped=defaultdict(list)
    for p in paths:
        e=load_public(p,plans)
        grouped[e["phase"]].append(e)
    check(grouped,"no public exports")
    report=dict(design_sha256=PIN,scope="D1 public paired cost and positive-session records",sources=[],
                phases={},paired=[],lots=[],sessions=[],hardware_qualification=False)
    used=set()
    pairs=[]
    for phase in ("valid","pilot","main"):
        rows,commits=[],[]
        previous=set()
        plan=plans[phase]
        target=len(plan)//10 if phase=="valid" else len(plan)*5
        for e in sorted(grouped[phase],key=lambda t:len(t["rows"])):
            check(e["source"] not in previous and len(e["rows"])>len(rows),"duplicate snapshot")
            check(e["rows"][:len(rows)]==rows and e["commits"][:len(commits)]==commits,"divergent prefix")
            check(len(e["commits"])>len(commits),"extended finalized cycle")
            previous.add(e["source"])
            rows,commits=e["rows"],e["commits"]
            full=len(rows)==len(plan)
            report["sources"].append(dict(phase=phase,cycles=len(commits),commitment_sha256=e["source"],
                                           arms=len(rows),added_arms=len(rows)-sum(item["added_arms"] for item in
                                           report["sources"] if item["phase"]==phase)))
            if phase!="valid":
                records=units(phase,rows)
                totals,lots,discordant=effects(phase,records,full,e["declared"])
        check(not used.intersection(commits),"commitment reused between phases")
        used.update(commits)
        info=dict(cycles=len(commits),key_deliveries=len(rows),classifications=10*len(rows),
                  target=target,observed=len(rows)//10 if phase=="valid" else 5*len(rows),
                  complete=len(rows)==len(plan),unit="session" if phase=="valid" else "document pair")
        report["phases"][phase]=info
        if not rows:
            continue
        if phase=="valid":
            for j in range(len(commits)):
                block=rows[10*j:10*j+10]
                times=[d["elapsed_ns"] for r in block for d in r["documents"]]
                report["sessions"].append(dict(session=j+1,deliveries=len(block),classifications=len(times),
                    classification_mean_ns=mean(times),classification_median_ns=statistics.median(times),
                    release_mean_ns=mean(r["release_ns"] for r in block),
                    completion_mean_ns=mean(r["completion_ns"] for r in block)))
        else:
            pairs.extend(records)
            report["paired"].extend(totals)
            report["lots"].extend(lots)
            info["discordant_outputs"]=discordant
    if report["phases"]["main"]["complete"]:
        report["bootstrap"]=dict(cluster="whole lot",clusters=10,draws=10000,seed=60001,ranks=[250,9750])
    return report,pairs

def tab(data,headers):
    stream=io.StringIO()
    writer=csv.DictWriter(stream,fieldnames=headers.split(),lineterminator="\n")
    writer.writeheader()
    writer.writerows(data)
    return stream.getvalue().encode()

def render(paths):
    report,pairs=aggregate(paths)
    cols="phase metric endpoint unit pairs control_ns guard_ns delta_ns"
    files={"report.json":packed(report),
           "endpoints.csv":tab(report["paired"],cols+" lower_ns upper_ns relative_half_width precision_target_met"),
           "lots.csv":tab(report["lots"],"lot "+cols),
           "pairs.csv":tab(pairs,"phase metric unit lot repeat cycle first document control_ns guard_ns delta_ns discordant"),
           "valid-sessions.csv":tab(report["sessions"],"session deliveries classifications classification_mean_ns "
                                     "classification_median_ns release_mean_ns completion_mean_ns"),
           "CAPTIONS.md":captions(report).encode()}
    files.update(plots(report,pairs))
    files["SHA256SUMS"]=checksum_map(files)
    return report,files

def captions(report):
    phases=report["phases"]
    main=phases["main"]
    text=["# RuntimeGuard E10 public receipt analysis","",
          "A repeated export of an earlier prefix contributes no additional measurements. "
          "The same batch and document positions identify the paired workloads. "
          "Guarded minus control times are positive when the guarded arm takes longer.","",
          "| Phase | Observed | Target | Unit | Classified inputs | Key deliveries |",
          "| --- | ---: | ---: | --- | ---: | ---: |"]
    for phase,t in phases.items():
        text.append(f"| {phase} | {t['observed']} | {t['target']} | {t['unit']} | {t['classifications']} | {t['key_deliveries']} |")
    text+=["","**Coverage.** Each tile records one ten-document delivery for the valid-session series, "
        "or two matched ten-document deliveries for the cost arms. An unfilled tile represents "
        "a position absent from the supplied views. The two pilot batches remain separate from the main estimate.",""]
    if main["observed"]:
        text+=["**Paired effects by lot.** Each mark is one guarded-minus-control difference, expressed in milliseconds. "
               "Classification is measured per document. Release and completion are measured once per batch. "
               "A diamond represents the arithmetic mean within a lot. Horizontal scales differ by endpoint.",""]
        if main["complete"]:
            text+=["**Mean effects.** The point estimates weight all ten complete lots equally. "
                   "Percentile 95% intervals use ordered draws 250 and 9,750 of 10,000 resamples "
                   "of ten whole lots with replacement and seed 60001. All repeats and document positions "
                   "travel together. The precision measure is half the interval width divided by the control mean. "
                   "The 1% criterion concerns precision and cannot establish equivalence.",""]
        else:
            text+=["The main inventory is incomplete. Its summaries describe the available pairs only. "
                   "There is no confidence interval, hypothesis test or precision decision for this prefix.",""]
    text+=["Timing uses local monotonic clocks. Classification and decryption are timed on the guest. "
           "Controller release includes the proof of possession. Completion includes the wait until the controller "
           "observed delivery. These durations overlap and must not be added. Neither absolute timing uncertainty "
           "nor cross-host latency is identified by these files. Discordance counts compare output token IDs. "
           "The signed records, physical assignment, raw inputs, release transactions and attestation remain "
           "private checks. These views cannot qualify the hardware or establish full functional coverage.",""]
    return "\n".join(text)

def publish(paths,out,verify=False):
    check(all(out.resolve()!=p.resolve() and p.resolve() not in out.resolve().parents for p in paths),
          "output must be separate from public inputs")
    report,files=render(paths)
    if verify:
        check(not out.is_symlink() and {p.name for p in out.iterdir()}==set(files) and
              all(not (out/k).is_symlink() and (out/k).read_bytes()==v for k,v in files.items()),"output mismatch")
    else:
        check(not out.exists() and not out.is_symlink(),"new output directory required")
        out.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=out.parent) as temp:
            stage=Path(temp)/"report"
            stage.mkdir()
            for k,raw in files.items():
                (stage/k).write_bytes(raw)
            stage.rename(out)
    return report

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out",required=True,type=Path)
    cli.add_argument("--verify",action="store_true",help="compare an existing output byte for byte")
    cli.add_argument("views",type=Path,nargs="+")
    a=cli.parse_args()
    print(json.dumps(publish(a.views,a.out,a.verify)["phases"],sort_keys=True))
