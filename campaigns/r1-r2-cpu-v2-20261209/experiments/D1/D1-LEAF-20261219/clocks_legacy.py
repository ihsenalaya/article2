#!/usr/bin/env python3
"""D1 private-subnet clocks. Local entry points install() and sample().

Only the pilot sends UDP probes. UTC and local process times on the SSH
controller are never operands in the clock calculation. The instantaneous
worker-minus-pilot offset below is for scheduling, not a drift guarantee.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import subprocess as sp
import sys
import time

PILOT = "runtimeguard-pilot"
PEERS = {"runtimeguard-worker-a": "10.44.1.20", "runtimeguard-worker-b": "10.44.1.21"}
BIN = "/var/tmp/rg-d1fn/bin"
TOOLS = ("probe_private_clocks.py", "replay_private_clocks.py")
HERE = Path(__file__).resolve().parent


def check(ok, message):
    if not ok:
        raise ValueError(message)


def tool_files():
    for path in (HERE, HERE.parent / "scripts", HERE.parent.parent / "scripts",
                 HERE.parent.parent.parent / "scripts"):
        if all((path / x).is_file() for x in TOOLS):
            return [path / x for x in TOOLS]
    raise FileNotFoundError("QCPU probe_private_clocks.py and replay_private_clocks.py")


def load_tool(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


def participants(workers):
    names = list(workers)
    check(names and len(set(names)) == len(names) and set(names) <= set(PEERS), "worker roster")
    return names


def install(workers):
    from transport import send
    sources = [Path(__file__).resolve(), *tool_files()]

    def deploy(node):
        for src in sources:
            send(node, src, BIN + "/" + src.name)

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(deploy, [PILOT, *participants(workers)]))


def write_new(path, obj):
    with path.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(obj, out, sort_keys=True, indent=2, allow_nan=False)
        out.write("\n")


def identity(node):
    check(platform.node() == node, "unexpected clock participant")
    sync = sp.check_output(["timedatectl", "show", "-p", "NTPSynchronized", "-p", "NTP"],
                           text=True, timeout=4).splitlines()
    return dict(host=node, boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                clock_namespace=os.readlink("/proc/self/ns/time"), kernel=platform.release(),
                resolution_ns=round(1e9 * time.clock_getres(time.CLOCK_MONOTONIC)), sync=sync,
                clocksource=Path("/sys/devices/system/clocksource/clocksource0/current_clocksource")
                .read_text().strip(), clock=read_pair())


def read_pair():
    return dict(monotonic_ns=time.monotonic_ns(), realtime_ns=time.time_ns(),
                raw_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW), end_ns=time.monotonic_ns())


def use_probe():
    probe = load_tool(tool_files()[0])
    original = probe.read_clock

    def read_extended():
        row = original()
        row["raw_ns"] = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
        row["end_ns"] = time.monotonic_ns()
        return row

    probe.read_clock = read_extended
    return probe


def listen(node, nonce):
    # A separate, time-limited responder inherits no SSH streams and no
    # credentials. The nonce travels through a pipe, never in argv or files.
    meta = identity(node)
    child = sp.Popen([sys.executable, "-Bu", __file__, "serve", node], stdin=sp.PIPE,
                     stdout=sp.PIPE, stderr=sp.DEVNULL, start_new_session=True)
    child.stdin.write(json.dumps({"nonce": nonce}).encode())
    child.stdin.close()
    try:
        port = json.loads(child.stdout.readline())["port"]
        check(type(port) is int and 0 < port <= 65535, "invalid responder port")
        return {"worker": meta, "port": port}
    except Exception:
        child.terminate()
        child.wait(timeout=5)
        raise
    finally:
        child.stdout.close()


def client(node, port, nonce, label, start_ns=None):
    probe = use_probe()
    meta = identity(PILOT)
    stream = io.StringIO()
    result = {"pilot": meta, "node": node, "workload_created_before_probes": label != "before",
              "workload_created_after_probes": label != "before"}
    if start_ns is not None:
        now=time.monotonic_ns()
        check(type(start_ns) is int and start_ns-now<=8*10**9, "timed burst")
        time.sleep(max(0,(start_ns-now)/1e9))
        result["planned_start_ns"]=start_ns
    try:
        with redirect_stdout(stream):
            probe.measure(PEERS[node], port, nonce)
    except (OSError, ValueError, KeyError) as exc:
        # Keep rows already received. Do not copy exception text or the nonce.
        result["probe_error"] = type(exc).__name__
    result["pilot_end"] = read_pair()
    result["samples"] = [json.loads(line) for line in stream.getvalue().splitlines()]
    result["pilot_replay"] = load_tool(tool_files()[1]).summarize(
        {"reference": PILOT, "observations": [result]})["nodes"][node]
    return result


def remote():
    action, node = sys.argv[1:]
    check(node in PEERS, "not a campaign worker")
    request = json.load(sys.stdin)
    nonce = request["nonce"]
    check(re.fullmatch(r"[a-f0-9]{32}", nonce), "invalid private probe request")
    if action == "serve":
        check(platform.node() == node, "listener host changed")
        # No persistent service. This deadline includes the 24 x 400 ms
        # maximum receive timeout and the handoff to the pilot.
        signal.alarm(20)
        use_probe().listen(PEERS[node], nonce)
        return
    if action == "listen":
        out = listen(node, nonce)
    elif action == "client":
        check(0 < request["port"] <= 65535, "port")
        out = client(node, request["port"], nonce, request["label"],request.get("start_ns"))
    else:
        raise ValueError("unexpected clock command")
    print(json.dumps(out, separators=(",", ":"), allow_nan=False))


def exchange(node, label, start_ns=None):
    from transport import ssh
    request = {"nonce": secrets.token_hex(16), "label": label}
    if start_ns is not None:request["start_ns"]=start_ns
    obs = {"node": node, "samples": []}
    stage = "listen"
    try:
        prefix = "exec python3 -Bu " + BIN + "/clocks_legacy.py "
        responder = json.loads(ssh(node, prefix + "listen " + node,
                                   body=json.dumps(request).encode(), timeout=12))
        obs["worker"] = responder["worker"]
        request["port"] = responder["port"]
        stage = "client"
        reply = json.loads(ssh(PILOT, prefix + "client " + node,
                               body=json.dumps(request).encode(), timeout=21))
        check(reply["node"] == node, "clock source mismatch")
        obs.update(reply)
    except Exception as exc:
        # Preserve the other worker's data if one SSH channel fails.
        obs["error"] = stage + "/" + type(exc).__name__
    return obs


def anchor(observation, report):
    name = observation["node"]
    check(name in PEERS and not observation.get("error") and not observation.get("probe_error"),
          "incomplete clock exchange")
    for role, host in (("pilot", PILOT), ("worker", name)):
        meta = observation[role]
        check(meta["host"] == host and meta["boot_id"] and "NTPSynchronized=yes" in meta["sync"],
              "clock participant identity or synchronization")
    rows = observation["samples"]
    check(len(rows) == 24 and all(r["sample"] == i and r["target"] == PEERS[name]
          and r["status"] in ("timeout", "observed") for i, r in enumerate(rows)), "probe roster")
    check(report == observation["pilot_replay"], "clock replay mismatch")
    best = report.get("monotonic_ns")
    check(best is not None, "no usable exchange")
    chosen = rows[best["sample"]]
    a, b = [chosen[k]["monotonic_ns"] for k in ("t1", "t4")]
    lo, hi = best["lower"], best["upper"]
    check(lo <= hi and hi - lo == best["width"], "invalid offset interval")
    return {"lower_ns": lo, "upper_ns": hi, "pilot_mono_ns": (a + b) // 2,
            "pilot_window_ns": [a, b], "sample": best["sample"], "width_ns": hi - lo,
            "pilot_boot_id": observation["pilot"]["boot_id"],
            "worker_boot_id": observation["worker"]["boot_id"]}


def sample(workers, out, label, start_ns=None):
    """Return each worker's (lower offset, upper offset, pilot anchor), all in ns."""
    check(re.fullmatch(r"[A-Za-z0-9_-]{1,60}", label), "invalid sample label")
    names = participants(workers)
    directory = Path(out) / "clocks"
    directory.mkdir(parents=True, exist_ok=True)
    raw = directory / (label + ".json")
    check(not raw.exists(), "clock label already recorded")
    tools = tool_files()
    with ThreadPoolExecutor(len(names)) as pool:
        records = list(pool.map(lambda w: exchange(w, label, start_ns), names))
    source = {"reference": PILOT, "label": label, "observations": records,
              "tools_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in tools}}
    write_new(raw, source)
    summary = load_tool(tools[1]).summarize(source)
    write_new(directory / (label + "-summary.json"), summary)
    mapped = {}
    for obs in records:
        name = obs["node"]
        try:
            mapped[name] = anchor(obs, summary["nodes"][name])
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            mapped[name] = {"error": str(exc)}
    write_new(directory / (label + "-anchors.json"), mapped)
    check(not any("error" in data for data in mapped.values()), "unusable clocks in " + label)
    check(len({data["pilot_boot_id"] for data in mapped.values()}) == 1, "pilot boot mismatch")
    return {name: (x["lower_ns"], x["upper_ns"], x["pilot_mono_ns"]) for name, x in mapped.items()}


if __name__ == "__main__":
    remote()
