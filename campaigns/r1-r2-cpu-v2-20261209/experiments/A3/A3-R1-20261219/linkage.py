"""Offline A3 worker replay. The API supplies the Pod UID and launcher CID."""
import re

UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
STAMP = re.compile(r"\s(\d+)\.(\d{6}):\s+")
EXEC = re.compile(r"sched_process_exec: filename=/runtime-guard-launcher pid=(\d+) old_pid=(\d+)\b")


def need(test, reason):
    if not test:
        raise ValueError(reason)


def number(n):
    return type(n) is int and n > 0


def single(rows, reason):
    need(len(rows) == 1, reason)
    return rows[0]


def stamp(line):
    m = STAMP.search(line)
    need(m, "bad kernel time")
    return int(m[1]) * 1_000_000_000 + int(m[2]) * 1000


def clocks(a, b):
    need(a["ready"] is True and b["ok"] is True and b["clean"] is True, "worker incomplete")
    need(a["id"] == b["id"] and re.fullmatch("[a-f0-9]{12}", a["id"]), "series mismatch")
    need(a["namespace"] == b["namespace"] == "run-rgs-a3-" + a["id"], "namespace mismatch")
    need(a["boot"] == b["boot"] and re.fullmatch(UUID, a["boot"]), "worker reboot")
    for x in (a, b):
        need(x["clock"] == "mono_raw" and "[mono_raw]" in x["trace_clock"].split(), "clock mismatch")
    for key in ("raw_ns", "mono_ns"):
        need(number(a[key]) and number(b[key]) and a[key] < b[key], "invalid worker interval")
    need(not b["trace_partial"] and not b["trace_lost"] and b["stats"], "incomplete trace")
    for cpu, data in b["stats"].items():
        need(re.fullmatch(r"cpu\d+", cpu), "missing CPU")
        for counter in ("overrun", "commit overrun", "dropped events"):
            need(re.findall(r"^" + counter + r":\s*(\d+)\s*$", data, re.M) == ["0"], "trace loss")
    return a["raw_ns"], b["raw_ns"]


def _correlate(ready, finish, uid, cid):
    lo, hi = clocks(ready, finish)
    need(re.fullmatch(UUID, uid) and re.fullmatch("[0-9a-f]{64}", cid), "bad launcher identity")
    owned = finish["owned"]
    need(cid in owned and owned[cid]["uid"] == uid, "CID to Pod mismatch")
    sources = owned[cid]["sources"]
    need(sources and set(sources) <= {"cri", "link"}, "missing launcher inventory")
    need(sum(row["uid"] == uid for row in owned.values()) == 1, "multiple launchers for UID")
    suffix = "pod" + uid.replace("-", "_") + ".slice/cri-containerd-" + cid + ".scope"
    trace = finish["trace"]
    create = single([line for line in trace if "cgroup_mkdir:" in line and cid in line],
                    "missing or ambiguous cgroup creation")
    path = re.search(r"\bpath=(/\S+)", create)
    cg = re.search(r"\bid=(\d+)\b", create)
    need(path and path[1].endswith(suffix) and cg and int(cg[1]) > 0, "wrong cgroup")
    created = stamp(create)
    need(lo - 1000 <= created <= hi + 1000, "creation outside acquisition")
    # Containerd notifications can arrive after exec. Bind by identity, never by order.
    seen, witnesses = {}, {}
    for e in finish["events"]:
        if e["cid"] != cid:
            continue
        topic = e["topic"]
        need(topic in ("/containers/create", "/tasks/create", "/tasks/start") and topic not in seen,
             "unknown or repeated containerd event")
        tick = e["seen_raw_ns"]
        need(number(tick) and lo <= tick <= hi, "containerd event outside acquisition")
        seen[topic] = tick
        if topic != "/containers/create":
            need(number(e["pid"]), "bad task PID")
            witnesses[topic] = e["pid"]
    for p in finish["proc"]:
        if p["cid"] != cid:
            continue
        need(p["uid"] == uid and number(p["pid"]) and lo <= p["lo_ns"] <= p["hi_ns"] <= hi,
             "invalid proc witness")
        need("proc" not in witnesses, "repeated proc witness")
        witnesses["proc"] = p["pid"]
    need(len(set(witnesses.values())) <= 1, "conflicting task identity")

    attached = {}
    for line in trace:
        if "cgroup_attach_task:" not in line or cid not in line:
            continue
        dest = re.search(r"\b(?:dst_)?path=(/\S+)", line)
        cgid = re.search(r"\b(?:dst_)?id=(\d+)\b", line)
        task = re.search(r"\bpid=(\d+)\b", line)
        need(dest and dest[1] == path[1] and cgid and cgid[1] == cg[1] and task,
             "invalid attachment identity")
        ts = stamp(line)
        need(created <= ts <= hi + 1000, "attachment outside lifecycle")
        attached.setdefault(int(task[1]), []).append(ts)
    execs = []
    for line in trace:
        m = EXEC.search(line)
        if not m:
            continue
        pid = int(m[1])
        if pid in witnesses.values() or pid in attached:
            ts = stamp(line)
            if pid in witnesses.values() or min(attached[pid]) <= ts:
                execs.append((pid, ts))
    pid, started = single(execs, "missing or ambiguous launcher exec")
    need(pid > 0 and created <= started <= hi + 1000, "exec outside lifecycle")
    need(all(p == pid for p in witnesses.values()), "PID mismatch")
    if pid in attached and min(attached[pid]) <= started:
        witnesses["cgroup_attach_task"] = pid
    need(witnesses, "PID unbound")
    return dict(uid=uid, cid=cid, cgroup_id=int(cg[1]), pid=pid, pid_sources=sorted(witnesses),
                created_ns=created, started_ns=started, clock="mono_raw", resolution_ns=1000,
                container_create_seen_raw_ns=seen.get("/containers/create"),
                task_create_seen_raw_ns=seen.get("/tasks/create"),
                task_start_seen_raw_ns=seen.get("/tasks/start"))


def correlate(ready, finish, uid, cid):
    """Raise ValueError on absent or inconsistent primary lifecycle evidence."""
    try:
        return _correlate(ready, finish, uid, cid)
    except (KeyError, TypeError, AttributeError, IndexError) as err:
        raise ValueError("invalid lifecycle record") from err
