"""Read-only format regression on the archived worker-A SR3-001 capture.

This exercises only trace and agent parsing. S used multiple probe threads,
whereas the D1 witness is the main thread. No new or signed D1 outcome.
"""
import argparse
import collections
from pathlib import Path
import observe as o


def replay(folder,cpus):
    def get(file):
        return o.parse(o.file_bytes(folder/file))
    first = get("identity.json")["first"]
    ctx = dict(boot=first["boot"],pid=first["pid"],leaf=first["leaf"])
    begin,end = get("trace-begin.json"),get("trace-end.json")
    rows = [o.parse(line) for line in o.file_bytes(folder/"probe.jsonl").splitlines()]
    o.need(len(rows)==len({r["id"] for r in rows})==1000,"S record count")
    tids = {j:int(i) for i,j in first["ns"].items()}
    o.need(len(tids)==len(first["ns"]),"ambiguous archive TID mapping")
    selected = [r for r in rows if tids.get(r["tid_ns"])==ctx["pid"]]
    log = o.file_bytes(folder/"agent.log").decode()
    events = list(o.agent_events(log))
    relevant = [e for e in events if e["leaf"]==ctx["leaf"] and e["host_pid"]==ctx["pid"]]
    subset = "\n".join(line for line in log.splitlines() if 'msg="startup connect"' in line and
                       ("leaf="+str(ctx["leaf"])+" ") in line)
    stats = collections.Counter()
    used = set()
    for r in selected:
        # Project observed S field names onto the common time and target fields.
        # There is no guest signature or independent D1 witness in this data set.
        user = dict(begin_ns=r["begin_ns"],connect_end_ns=r["return_ns"],target=dict(port=r["port"]))
        kernel = o.parse_trace(begin,end,ctx,user,cpus)
        hook = o.join(subset,kernel,user,ctx)
        key = (hook["host_tid"],hook["verdict_ns"])
        o.need(key not in used and kernel["retval"]==-r["connect_errno"],"reuse or bad syscall return")
        used.add(key)
        stats[(kernel["retval"],hook["mode"],hook["decision"])] += 1
    o.need(len(rows)==len(relevant) and len(used)==len(selected)>0,"incomplete format replay")
    return dict(historical_only=True, physical_runs=0, D1_observations=0, probe_calls=len(rows),
                first_snapshot_main_thread_calls=len(selected), other_or_unmapped=len(rows)-len(selected),
                agent_calls_for_process=len(relevant), exact_raw_joins=len(used),
                outcomes=[dict(retval=k[0],mode=k[1],decision=k[2],count=n) for k,n in sorted(stats.items())])


if __name__=="__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("archive",type=Path)
    cli.add_argument("--cpus",type=int,required=True)
    opt = cli.parse_args()
    print(o.w.wire(replay(opt.archive,opt.cpus)).decode())
