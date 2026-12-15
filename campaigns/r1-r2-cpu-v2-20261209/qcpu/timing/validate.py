"""Check complete exports and repeat the original private-clock replay."""
import json
from pathlib import Path
import sys
from collect import HOSTS, PEERS, PHASES, LOAD, bursts, source, SCRIPTS, require
sys.path.insert(0,str(SCRIPTS))
from replay_private_clocks import summarize


def rows(path):
    data = path.read_bytes()
    require(data.endswith(b"\n"),"Truncated file")
    return list(map(json.loads,data.splitlines()))


def validate(root):
    initial = {x["host"]: x for x in json.loads((root/"hosts.json").read_bytes())}
    require(set(initial)==set(HOSTS),"Lab")
    report = {}
    for phase in PHASES:
        segments, count = bursts(phase)
        total = observed = 0
        monitors = {}
        for n in HOSTS:
            data = rows(root/f"{phase}-{n}.jsonl")
            a,b = data[0],data[-1]
            for m in (a["begin"],b["end_state"]):
                require(m["host"]==n and m["boot_hash"]==initial[n]["boot_hash"], "Host continuity")
            require(a["pressure_tasks"]==b["active"]==(LOAD[n] if phase=="load-during" else 0),"Pressure count")
            require([r["i"] for r in data[1:-1]]==list(range(len(data)-2)),"Scheduler rows")
            monitors[n]=len(data)-2
        for j in range(segments):
            batch = source(root,phase,j)
            for e in batch["observations"]:
                samples = e["samples"]
                require([(s["burst"],s["sample"]) for s in samples]==
                        [(k,i) for k in range(count) for i in range(24)], "Exchange index")
                for s in samples:
                    require(s["target"]==PEERS[e["node"]] and s["status"] in ("timeout","observed"), "Probe")
                    total += 1
                    if s["status"]=="observed":
                        observed += 1
                        for q in ("t1","t2","t3","t4"):
                            require(all(isinstance(s[q][k],int) for k in
                                ("monotonic_ns","realtime_ns","raw_ns","end_ns")), "Clock reading")
            require(summarize(batch)==json.loads((root/f"{phase}-{j}-pilot.json").read_bytes()),
                    "Pilot replay mismatch")
        report[phase] = dict(requested=total, observed=observed, local=monitors)
    return report


if __name__=="__main__":
    print(json.dumps(validate(Path(sys.argv[1])),indent=2))
