"""Replay D1 clock probes without exporting host IDs, absolute times or boot timestamps."""
import argparse
import json
import math
from pathlib import Path
import tempfile
import collect as c
from collect import need,dump,read,sha

FILES=("samples.jsonl","bounds.json")
# Stages describe the physical order, including failed sets and follow-up checks.
# Ordered output is not evidence that a planned start occurred.
def order():
    yield from ("before", "protected", "after-D1-F-valid-01", "after-D1-Q6-valid-01")
    yield from ("after-cost-%02d" % i for i in range(8))
    yield from ("after-D1-F-valid-%02d" % i for i in range(2, 11))
    yield "after-D1-Q7-valid-01"
    yield from ("after-D1-Q7-cost-%02d" % i for i in range(8))
    yield from ("after-D1-Q7-valid-%02d" % i for i in range(2, 11))
    for i in range(1, 11):
        yield "after-D1-Q8-valid-%02d" % i
        if i == 3:
            yield from ("requalification-03-%d" % j for j in range(1, 4))
    yield from ("after-D1-F-revoke-%02d" % i for i in range(1, 11))
    yield from ("after-D1-F-gpu_deny-%02d" % i for i in range(1, 11))

STAGES=list(order())

def derive(stage,index,r,commit):
    lower,upper,remote=r["lower_ns"],r["upper_ns"],r["remote_utc"]
    duration=r["utc1"]-r["utc0"]
    need(all(type(v) is int for v in (r["utc1"],r["utc0"],remote,lower,upper,r["remote_mono"],
                                    r["span_ns"])) and remote-r["utc1"]==lower and remote-r["utc0"]==upper,
         "inconsistent UTC bracket")
    return dict(stage=stage,index=index,private_sha256=commit,lower_ns=lower,upper_ns=upper,
                span_ns=r["span_ns"],utc_elapsed_ns=duration,half_width_ns=(upper-lower+1)//2,
                controller_clock_gap_ns=abs(duration-r["span_ns"]),guest_resolution_s=r["resolution"])

def bounds(body):
    groups={}
    for line in body.splitlines(keepends=True):
        x=c.v.parse(line)
        c.exact(x,"stage index private_sha256 lower_ns upper_ns span_ns utc_elapsed_ns half_width_ns "
                  "controller_clock_gap_ns guest_resolution_s")
        need(dump(x)==line and x["stage"] in STAGES,"unknown probe")
        c.hexfield(x["private_sha256"])
        q=groups.setdefault(x["stage"],[])
        need(all(type(x[k]) is int for k in ("index","lower_ns","upper_ns","span_ns","utc_elapsed_ns",
                   "half_width_ns","controller_clock_gap_ns")) and x["index"]==len(q)+1 and
             x["span_ns"]>0 and x["upper_ns"]-x["lower_ns"]==x["utc_elapsed_ns"] and
             x["half_width_ns"]==(x["utc_elapsed_ns"]+1)//2 and
             x["controller_clock_gap_ns"]==abs(x["utc_elapsed_ns"]-x["span_ns"]),"invalid arithmetic")
        res=x["guest_resolution_s"]
        need(type(res) in (float,int) and math.isfinite(res) and 0<res<=1,"clock resolution")
        q.append(x)
    need(groups and list(groups)==[s for s in STAGES if s in groups],"empty or unordered sample")
    result=[]
    commits=set()
    for stage,q in groups.items():
        h=q[0]["private_sha256"]
        need(h not in commits and len(q)==4 and all(x["private_sha256"]==h for x in q),"incomplete or reused probe")
        commits.add(h)
        ok=all(x["controller_clock_gap_ns"]<=5000000 and x["guest_resolution_s"]<=.002 and
               x["utc_elapsed_ns"]>0 for x in q)
        best=min(q,key=lambda x:x["half_width_ns"])
        result.append(dict(stage=stage,valid_sample_set=ok,
            minimum_utc_half_width_ns=best["half_width_ns"] if ok else None,
            within_50ms_at_best_probe=ok and best["half_width_ns"]<=50000000,
            worst_resolution_s=max(x["guest_resolution_s"] for x in q),
            maximum_controller_gap_ns=max(x["controller_clock_gap_ns"] for x in q)))
    return dict(probes=4*len(groups),direction="guest UTC minus controller UTC",
                method="outbound and return UTC bracket at the command response sample",
                limit="Conditional sample bounds only. No drift model or event-specific interhost bound.",
                results=result)

def replay(out):
    need(not out.is_symlink() and {p.name for p in out.iterdir()}==set(FILES)|{"SHA256SUMS"},"unexpected files")
    files={f:read(out,f) for f in FILES}
    need(c.checksum_table(files)==read(out,"SHA256SUMS"),"hash drift")
    stats=bounds(files["samples.jsonl"])
    need(files["bounds.json"]==dump(stats),"reported bounds drift")
    return stats

def export(source,out):
    need(not out.exists() and not out.is_symlink(),"new export path required")
    parts=[]
    found = {p.name for p in source.glob("*-clock.json")}
    need(found <= {s+"-clock.json" for s in STAGES}, "unclassified clock record")
    for stage in STAGES:
        file=stage+"-clock.json"
        if not (source/file).exists():
            continue
        raw=read(source,file)
        for i,sample in enumerate(c.v.parse(raw),1):
            parts.append(dump(derive(stage,i,sample,sha(raw))))
    body=b"".join(parts)
    files=dict(zip(FILES,(body,dump(bounds(body)))))
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        staging=Path(temp)/"public"
        staging.mkdir()
        for name,content in files.items():
            (staging/name).write_bytes(content)
        (staging/"SHA256SUMS").write_bytes(c.checksum_table(files))
        result=replay(staging)
        staging.rename(out)
    return result

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest="command",required=True)
    sub=modes.add_parser("export")
    sub.add_argument("source",type=Path)
    sub.add_argument("public",type=Path)
    modes.add_parser("replay").add_argument("public",type=Path)
    a=cli.parse_args()
    result=export(a.source,a.public) if a.command=="export" else replay(a.public)
    print(json.dumps(result,sort_keys=True))
