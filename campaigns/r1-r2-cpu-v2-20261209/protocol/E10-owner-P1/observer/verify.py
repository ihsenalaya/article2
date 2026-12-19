"""Private replay of kernel observer records. No inference from mere silence."""
import hashlib
import json
from pathlib import Path


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _unique(items):
    result = dict(items)
    _need(len(items) == len(result), "duplicate JSON key")
    return result


def _load(raw):
    return json.loads(raw, object_pairs_hook=_unique)


def check_identity(ready, observation, hook):
    """Check immediately before permit presentation on the held OCI path."""
    o, p, a = observation, hook["observed"], hook["after_nvidia"]
    _need(ready["simulated"] is False and ready["boot"] == o["Boot"] == p["boot"] == a["boot"]
          and ready["pid"] == o["PID"] == p["pid"] == a["pid"]
          and ready["leaf"] == int(o["Cgroup"]) == p["leaf"]
          and ready["start_ticks"] == o["StartTicks"] == p["process_start_ticks"]
          and o["ContainerID"] == p["container_id"] == a["id"]
          and a["status"] == "created", "held OCI identity mismatch")
    _need(all(type(ready[k]) is int and ready[k] > 0 for k in ("start_ns", "pid", "start_ticks", "leaf"))
          and type(ready["exe"]) is str and ready["exe"]
          and not any(s in Path(ready["exe"]).name.lower() for s in ("python", "vllm")),
          "expected a technical process before the workload")
    return ready


def verify(folder, observation, hook):
    """Return descriptive outcomes. A complete adverse outcome is not dropped."""
    files = ("attached.json", "ready.json", "result.json", "events.jsonl")
    raw = {name: (Path(folder)/name).read_bytes() for name in files}
    attached, ready, result = [_load(raw[name]) for name in files[:3]]
    check_identity(ready, observation, hook)
    _need(attached["boot"] == ready["boot"] and 0 < attached["attached_ns"] <= ready["start_ns"]
          and all(result[k] == ready[k] for k in ("pid", "boot", "leaf", "start_ns", "start_ticks", "exe"))
          and result["end_ns"] > result["start_ns"], "execution window mismatch")
    rows = [_load(line) for line in raw["events.jsonl"].splitlines()]
    _need(result["simulated"] is False and result["complete"] is True and not result.get("error")
          and result["withdrawn"] is True and result["generated"] == result["recorded"] == len(rows)
          and result["dropped"] == 0, "observer loss or incomplete retirement")
    seen, exits, execs = set(), [], []
    previous = ready["start_ns"]
    for row in rows:
        t, pid, tid = row["monotonic_ns"], row["pid"], row["tid"]
        key = (t, pid, tid)
        _need(all(type(n) is int and n > 0 for n in key)
              and previous <= t <= result["end_ns"] and row["leaf"] == ready["leaf"]
              and key not in seen and row["kind"] in ("exec", "exit"), "unattributable event")
        if row["kind"] == "exec":
            _need(row.get("filename"), "missing successful executable")
            execs.append(row)
        elif pid == tid == ready["pid"]:
            exits.append(t)
        seen.add(key)
        previous = t
    _need(len(exits) == result["leader_exits"] == 1 and len(execs) == result["exec_count"]
          and all(x["monotonic_ns"] < exits[0] for x in execs if x["pid"] == ready["pid"]),
          "unexpected execution or retirement chronology")
    first = execs[0] if execs else None
    return dict(observed_successful_exec=bool(execs),
                expected_dispatch=bool(first and first["pid"] == first["tid"] == ready["pid"]
                                       and first["filename"] == "/usr/bin/python3.12"),
                first_exec_ns=first["monotonic_ns"] if first else None,
                exec_count=len(execs), leader_exit_ns=exits[0], records=len(rows),
                dropped=result["dropped"], start_ns=ready["start_ns"], end_ns=result["end_ns"],
                files={k: hashlib.sha256(v).hexdigest() for k, v in raw.items()})
