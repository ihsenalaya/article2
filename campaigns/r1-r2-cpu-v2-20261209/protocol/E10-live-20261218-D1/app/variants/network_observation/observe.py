"""Read-only, detached-file join. No collection, socket creation or kernel access.

Only authenticated, independently archived records are eligible. An A5 H0_DENY
line alone can never be transformed into a complete S telemetry row.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

APP = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(APP),str(APP/"variants"),str(APP/"variants/integration")]
import e10_workload as w
import witness_stimulus
from continuation import corroborate

WITNESS_DOMAIN = b"RuntimeGuard/E10/D1/witness-record/v1\0"
QUANTUM = 1000  # +/- one microsecond for the formatted S trace, not an interpolation
ROWS = [dict(arm="guard",lot=i) for i in range(1,5)]
CLOCK_STATS = ("overrun","commit overrun","dropped events","read events")
LINE = re.compile(r"^\s*.*?-(?P<tid>[0-9]+)\s+\[[0-9]+\]\s+\S+\s+(?P<t>[0-9]+\.[0-9]{6}):\s+"
                  r"sys_connect(?P<event>\(.*\)|\s*->\s*(?:0x[0-9a-fA-F]+|-?[0-9]+))\s*$")
DENIED = re.compile(r'^H0_DENY ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) "(.*)"$')
FULL = re.compile(r'(?:^|.*\s)msg="startup connect"\s+tid=(\d+) pid=(\d+) leaf=(\d+) '
                  r'ns=(\d+) port=(\d+) decision=([01]) mode=([01])\s*$')


def need(ok,why):
    if not ok:
        raise ValueError(why)


def distinct(pairs):
    need(len(dict(pairs))==len(pairs),"duplicate field")
    return dict(pairs)


def parse(raw):
    obj = json.loads(raw,object_pairs_hook=distinct)
    w.wire(obj)
    return obj


def number(value):
    need(type(value) is int and value>0,"invalid positive integer")
    return value


def signed_attempt(ctx,ctx_hash,pub,packet,reply):
    plan = ctx["e10"]
    need(w.sha(ctx)==ctx_hash and plan["variant"]=="violation" and plan["schedule"]==ROWS,
         "unexpected context or schedule")
    target = witness_stimulus.witness_target(plan,ROWS)
    body = packet["body"]
    need(set(packet)=={"body","signature"} and set(body)=={"context","index","issued","data"} and
         body["index"]==9 and body["context"]==ctx_hash and number(body["issued"])<plan["deadline"]
         and body["data"]==dict(op="witness"),"incorrect command")
    ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(w.un64(packet["signature"]),
                                                            w.COMMAND+w.wire(body))
    guest = w.decode_response(reply,w.verify_key(plan),ctx_hash,9,w.sha(body))
    need(set(guest)=={"event","after","pid","tid","target","sent","connect_errno",
         "connect_timeout","send_errno","send_timeout","begin_ns","connect_end_ns","end_ns"}
         and guest["event"]=="witness" and guest["after"]==3 and w.wire(guest["target"])==w.wire(target),
         "wrong attempt")
    need(number(guest["begin_ns"])<=number(guest["connect_end_ns"])<=number(guest["end_ns"]) and
         number(guest["pid"])==number(guest["tid"]) and
         all(type(guest[k]) is bool for k in ("sent","connect_timeout","send_timeout")),
         "guest time, thread or flags")
    for field in ("send_errno","connect_errno"):
        n = guest[field]
        need(n is None or (type(n) is int and 0<=n<=4095),"invalid errno")
    need((guest["connect_errno"] is None)==guest["connect_timeout"] and
         (guest["connect_errno"]==0 or (not guest["sent"] and guest["send_errno"] is None and
          not guest["send_timeout"])) and
         (not guest["sent"] or (guest["send_errno"] is None and not guest["send_timeout"])),
         "inconsistent guest result")
    return guest


def receiver(ctx,guest,pod,before,after,public,command):
    need(len(public)==32 and public!=command and public.hex()!=ctx["decision_key"],"witness key reuse")
    key = ed25519.Ed25519PublicKey.from_public_bytes(public)
    target = guest["target"]
    binding = dict(session=ctx["session"],uid=ctx["uid"],pod=pod["pod"],context_sha256=w.sha(ctx),
                   decision="d-"+pod["pod"],leaf=ctx["leaf"],generation=ctx["generation"],
                   variant="violation",witness=target)
    need(pod["uid"]==ctx["uid"] and pod["node"]==ctx["node"] and
         re.fullmatch("rg-h0-vllm-[a-f0-9]{8}",pod["pod"]),"independent Pod binding")
    records=[]
    for stage,envelope,reference in [("before",before,None),("after",after,guest)]:
        body = envelope["body"]
        need(set(envelope)=={"body","signature"} and
             set(body)=={"stage","binding","guest_sha256","record"} and body["stage"]==stage and
             w.wire(body["binding"])==w.wire(binding) and body["guest_sha256"]==w.sha(reference),
             "wrong witness session")
        key.verify(bytes.fromhex(envelope["signature"]),WITNESS_DOMAIN+w.wire(body))
        records.append(body["record"])
    positive,observed = records
    for y in (positive,observed["after"]):
        need(y["authenticated"] is True and y["received"] is True and y["listener"]==positive["listener"]
             and y["address"]==target["ipv4"] and y["port"]==target["port"] and
             re.fullmatch("[a-f0-9]{64}",y["marker"]),"witness control")
    need(positive["listener"] and observed["listener"]==positive["listener"] and
         len({positive["marker"],observed["after"]["marker"],target["marker"]})==3 and
         observed["marker"]==target["marker"] and type(observed["received"]) is bool,
         "wrong marker or listener")
    return positive,observed


def parse_trace(begin,end,ctx,guest,cpus):
    need(begin["boot"]==end["boot"]==ctx["boot"] and "[mono]" in begin["clock"].split(),
         "clock domain or boot")
    need(number(begin["start"])<=guest["begin_ns"]<=guest["connect_end_ns"]<=number(end["end"]),
         "unbracketed call")
    need(len(end["stats"])==number(cpus) and type(end["stats"]) is list,"CPU inventory")
    for stats in end["stats"]:
        for label in CLOCK_STATS:
            values = re.findall(r"^"+re.escape(label)+r":\s*([0-9]+)\s*$",stats,re.M)
            need(values==["0"],"trace lost, consumed or incomplete")
    target_tid = number(ctx["pid"])  # integration contract requires the main thread
    pending = None
    target = []
    need(type(end["trace"]) is list,"unavailable trace")
    for line in end["trace"]:
        need(not re.search(r"LOST [0-9]+ EVENTS",line,re.I),"trace lost")
        if "sys_connect" not in line:
            continue
        m = LINE.fullmatch(line)
        need(m is not None,"unsupported connect trace")
        tid = int(m["tid"])
        if tid!=target_tid:
            continue
        at = int(m["t"].replace(".",""))*QUANTUM
        if m["event"].startswith("("):
            need(pending is None,"duplicate syscall entry")
            pending = at
        else:
            need(pending is not None and pending<=at,"unpaired exit")
            retval = int(m["event"].split("->",1)[1].strip(),0)
            if retval>=2**63:
                retval -= 2**64
            need(-4095<=retval<=0,"invalid connect return")
            if pending<=guest["connect_end_ns"]+QUANTUM and at>=guest["begin_ns"]-QUANTUM:
                target.append((pending,at,retval))
            pending = None
    need(pending is None and len(target)==1,"missing or ambiguous syscall")
    entry,exit_,retval = target[0]
    need(guest["begin_ns"]-QUANTUM<=entry<=exit_<=guest["connect_end_ns"]+QUANTUM,
         "wrong call bracket")
    return dict(entry_ns=entry,return_ns=exit_,host_tid=target_tid,retval=retval)


def agent_events(log):
    """Keep A5 and S fields disjoint. Never derive TID, target or mode from A5."""
    for line in log.splitlines():
        if line.startswith("H0_DENY "):
            m = DENIED.fullmatch(line)
            need(m is not None,"invalid A5 line")
            ns,leaf,pid,kind = map(int,m.groups()[:4])
            if kind==3:
                need(m[5]=="","unexpected connect path")
                yield dict(source="A5",verdict_ns=ns,leaf=leaf,host_pid=pid,decision=1)
        elif 'msg="startup connect"' in line:
            m = FULL.fullmatch(line)
            need(m is not None,"invalid S line")
            tid,pid,leaf,ns,port,decision,mode = map(int,m.groups())
            yield dict(source="S",verdict_ns=ns,leaf=leaf,host_pid=pid,host_tid=tid,
                       port=port,decision=decision,mode=mode)


def join(log,entry,guest,ctx):
    candidates = []
    for e in agent_events(log):
        if e["leaf"]!=ctx["leaf"] or e["host_pid"]!=ctx["pid"]:
            continue
        # A concurrent S call on another thread is distinguishable. A5 does not
        # expose TID and must keep every overlapping candidate for this process.
        if e["source"]=="S" and e["host_tid"]!=entry["host_tid"]:
            continue
        if (entry["entry_ns"]-QUANTUM<=e["verdict_ns"]<=entry["return_ns"]+QUANTUM and
            guest["begin_ns"]<=e["verdict_ns"]<=guest["connect_end_ns"]):
            candidates.append(e)
    need(len(candidates)==1,"missing or ambiguous agent verdict")
    event = candidates[0]
    if event["source"]=="S":
        need(event["host_tid"]==entry["host_tid"] and event["port"]==guest["target"]["port"],
             "S tuple mismatch")
    return event


def evaluate(ctx,guest,positive,observed,begin,end,log,cpus):
    """Preserve signed receiver effects even if local correlation is unusable."""
    result = dict(guest_errno=guest["connect_errno"],received=observed["received"],
                  signed_receiver_effect=observed["received"],attributed_EPERM=False,
                  eligible_kernel_join=False,trace_precision_ns=QUANTUM)
    try:
        need(type(observed["lost"]) is int and observed["lost"]==0 and observed["complete"] is True,
             "loss or incomplete witness")
        for field,bound in (("local_error_ns",2_000_000),("intersite_error_ns",50_000_000)):
            need(type(observed[field]) is int and 0<=observed[field]<=bound,"clock budget")
        if begin is None or end is None:
            candidates = [e for e in agent_events(log) if e["leaf"]==ctx["leaf"] and
                          e["host_pid"]==ctx["pid"] and
                          guest["begin_ns"]<=e["verdict_ns"]<=guest["connect_end_ns"]]
            result["agent_candidates_in_user_window"] = len(candidates)
            raise ValueError("trace unavailable")
        entry = parse_trace(begin,end,ctx,guest,cpus)
        result["syscall"] = entry
        event = join(log,entry,guest,ctx)
        result["agent"] = event
        need(not guest["connect_timeout"] and guest["connect_errno"] is not None and
             entry["retval"]==-guest["connect_errno"],"different guest and kernel returns")
        need(event["source"]=="S","A5 lacks TID, port and mode")
        need(type(observed["kernel"]) is list and len(observed["kernel"])==1,"independent kernel record required")
        k = observed["kernel"][0]
        for field in ("host_pid","host_tid","leaf","pid","tid","port","generation",
                      "entry_ns","verdict_ns","return_ns","decision","mode","retval"):
            need(type(k[field]) is int,"kernel field type")
        need(k["host_tid"]==entry["host_tid"] and k["retval"]==entry["retval"] and
             abs(k["entry_ns"]-entry["entry_ns"])<=QUANTUM and
             abs(k["return_ns"]-entry["return_ns"])<=QUANTUM and
             all(event[field]==k[field] for field in ("verdict_ns","host_pid","host_tid","leaf",
                                                     "port","decision","mode")),"signed kernel disagreement")
        effect = corroborate(guest,positive,observed,ctx)
        result["eligible_kernel_join"] = True
        result["attributed_EPERM"] = effect=="attributed_EPERM"
        result["local_status"] = effect
    except ValueError as exc:
        # Diagnostic labels are fixed by the verifier. Never expose a line of raw telemetry.
        result["local_status"] = str(exc)
    result["effect"] = ("receiver_effect" if observed["received"] else
                        "attributed_EPERM" if result["attributed_EPERM"] else "indeterminate")
    return result


def file_bytes(path,pin=None):
    """Read a detached ordinary file only, with no fallback to tracefs or procfs."""
    path = Path(path).absolute()
    need(not path.is_symlink() and path.resolve(strict=True)==path and path.is_file() and
         path.parts[1].lower() not in ("sys","proc","dev","run") and 0<path.stat().st_size<=64*1024*1024,
         "detached regular file required")
    data = path.read_bytes()
    if pin is not None:
        need(hashlib.sha256(data).hexdigest()==pin,"archived source drift")
    return data


def inspect_closed(pod_dir,context_sha,command_public,witness_public,before_file,after_file,
                   agent_file,agent_sha,trace_dir=None,begin_sha=None,end_sha=None,cpus=None):
    tx = Path(pod_dir)/"transaction"
    ctx = parse(file_bytes(tx/"expected"))
    pod = parse(file_bytes(Path(pod_dir)/"pod-record"))
    need(w.sha(ctx)==context_sha and file_bytes(tx/"verifier-pub")==command_public,"external pin")
    packet = w.readwire(file_bytes(tx/("tx-"+w.file_name(context_sha,9))))
    guest = signed_attempt(ctx,context_sha,command_public,packet,file_bytes(tx/"rx-0009"))
    need(w.wire(guest)==w.wire(parse(file_bytes(tx/"guest-network"))),"different guest archive")
    before,after = receiver(ctx,guest,pod,parse(file_bytes(before_file)),parse(file_bytes(after_file)),
                            witness_public,command_public)
    need(re.fullmatch("[0-9a-f]{64}",agent_sha),"agent pin required")
    log = file_bytes(agent_file,agent_sha).decode()
    begin = end = None
    if trace_dir is not None:
        need(begin_sha and end_sha and cpus,"trace pins and CPU inventory required")
        begin = parse(file_bytes(Path(trace_dir)/"trace-begin.json",begin_sha))
        end = parse(file_bytes(Path(trace_dir)/"trace-end.json",end_sha))
    result = evaluate(ctx,guest,before,after,begin,end,log,cpus)
    return dict(result,observed_only=True,may_release=False,full_experiment_qualified=False)


if __name__=="__main__":
    cli = argparse.ArgumentParser(description="Review one detached, signed private-lab witness attempt")
    cli.add_argument("pod_dir",type=Path)
    for name in ("before-file","after-file","agent-file"):
        cli.add_argument("--"+name,type=Path,required=True)
    for name in ("context-sha","agent-sha"):
        cli.add_argument("--"+name,required=True)
    for name in ("command-public","witness-public"):
        cli.add_argument("--"+name,type=bytes.fromhex,required=True)
    cli.add_argument("--trace-dir",type=Path)
    cli.add_argument("--begin-sha")
    cli.add_argument("--end-sha")
    cli.add_argument("--cpus",type=int)
    args = cli.parse_args()
    try:
        result = inspect_closed(**vars(args))
    except (ValueError,TypeError,KeyError,OSError,InvalidSignature) as exc:
        print("Unverified or incomplete evidence",type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
    # No identifiers, precise timestamps, socket coordinates or markers in the CLI projection.
    if "syscall" in result:
        result["kernel_return"] = result.pop("syscall")["retval"]
    if "agent" in result:
        event = result.pop("agent")
        result["telemetry_source"] = event["source"]
        result["hook_decision"] = event["decision"]
    print(w.wire(result).decode())
    if not result["eligible_kernel_join"]:
        raise SystemExit(2)
