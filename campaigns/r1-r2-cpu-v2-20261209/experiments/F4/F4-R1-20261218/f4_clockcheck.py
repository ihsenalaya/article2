"""Replay the private F4 clock bursts and project pilot events onto the worker."""
import hashlib
import json
from pathlib import Path
import re
from uuid import UUID

import clocks_legacy
import replay_private_clocks

WORKER = "runtimeguard-worker-a"
PILOT = "runtimeguard-pilot"
GUARD = 50_000_000
NS = 1_000_000_000
TOOLS = {
    "probe_private_clocks.py": "b6ec21099dd4fd4f2c853d98b7e9c942af3964fcac895c0cd619af528effbe3a",
    "replay_private_clocks.py": "e80cdf24dcb691a9c7337ee8a6f5b12da8093c98081b256efebf6d5831f214e6",
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def uint(value):
    check(type(value) is int and value >= 0, "expected nonnegative integer timestamp")
    return value


def unique(items):
    result = dict(items)
    check(len(result) == len(items), "duplicate key in clock record")
    return result


def read(directory, name):
    path = directory / name
    check(path.is_file() and not path.is_symlink(), "missing or linked " + name)
    return json.loads(path.read_bytes(), object_pairs_hook=unique, parse_constant=uint)


def same(a, b):
    # JSON comparison distinguishes an integer timestamp from true or a float.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def phases(directory):
    check(directory.is_dir() and not directory.is_symlink(), "missing clock folder")
    files = {f.name for f in directory.iterdir()}
    count = sum(bool(re.fullmatch(r"load[1-9][0-9]*\.json", name)) for name in files)
    labels = ["before", *(f"load{i+1}" for i in range(count)), "after", "close"]
    expected = {p+suffix for p in labels for suffix in (".json", "-summary.json", "-anchors.json")}
    check(count > 0 and files == expected, "missing or unexpected clock phase or sidecar")
    return labels


def identity(meta, name, boot):
    check(meta["host"] == name and meta["boot_id"] == boot and type(boot) is str
          and str(UUID(boot)) == boot and UUID(boot).int, "clock participant or boot mismatch")
    check(type(meta["sync"]) is list and "NTPSynchronized=yes" in meta["sync"]
          and "NTPSynchronized=no" not in meta["sync"], "unsynchronized clock")
    check(uint(meta["resolution_ns"]) > 0, "clock resolution")
    values = tuple(meta[k] for k in ("clock_namespace", "kernel", "clocksource"))
    check(all(type(v) is str and v for v in values), "clock identity")
    return values + (meta["resolution_ns"],)


class Timeline:
    """Check acquisition order locally and bound realtime minus monotonic."""
    def __init__(self):
        self.last = self.raw = 0
        self.offsets = []
        self.packet_ranges = []

    def add(self, clock, packet=False):
        first, last = uint(clock["monotonic_ns"]), uint(clock["end_ns"])
        real, raw = uint(clock["realtime_ns"]), uint(clock["raw_ns"])
        check(self.last <= first <= last and self.raw <= raw, "clock reversal or overlapping bursts")
        if packet:
            # Packet read_clock takes realtime FIRST. Its preceding sample's
            # end and its own monotonic timestamp bracket the realtime read.
            self.packet_ranges.append((real-first, real-self.last))
        else:
            # Identity read_pair instead brackets realtime with two local reads.
            self.offsets.extend([real-last, real-first])
        self.last, self.raw = last, raw
        return first

    def wall(self):
        low, high = min(self.offsets), max(self.offsets)
        check(high-low < GUARD, "realtime offset instability")
        check(all(a <= high+GUARD and b >= low-GUARD for a, b in self.packet_ranges),
              "packet realtime contradicts guarded offset")
        return [low, high]


def burst(directory, label, clocks, hosts, boots):
    src = read(directory, label+".json")
    check(src["label"] == label and src["reference"] == PILOT and src["tools_sha256"] == TOOLS,
          "clock phase, reference or tools")
    obs, = src["observations"]
    check(obs["node"] == WORKER and "error" not in obs and "probe_error" not in obs,
          "unexpected or failed exchange")
    check(all(obs[key] is (label != "before") for key in
              ("workload_created_before_probes", "workload_created_after_probes")), "probe phase flags")
    for role, name in (("pilot", PILOT), ("worker", WORKER)):
        value = identity(obs[role], name, boots[role])
        check(hosts.setdefault(role, value) == value, "clock identity changed")
        clocks[role].add(obs[role]["clock"])
    packets = []
    for i, row in enumerate(obs["samples"]):
        check(uint(row["sample"]) == i and row["target"] == "10.44.1.20", "packet source or sequence")
        if row["status"] == "timeout":
            check(all(k not in row for k in ("t1", "t2", "t3", "t4")), "timeout with timestamps")
            continue
        check(row["status"] == "observed", "packet status")
        a, b, c, d = (clocks[role].add(row[key], packet=True) for key, role in
                      (("t1", "pilot"), ("t2", "worker"), ("t3", "worker"), ("t4", "pilot")))
        check(c-d <= b-a, "empty packet offset interval")
        packets.append((a, b, c, d))
    clocks["pilot"].add(obs["pilot_end"])
    check(packets and len(obs["samples"]) == 24, "no observed exchanges or incomplete burst")
    summary = replay_private_clocks.summarize(src)
    report = summary["nodes"][WORKER]
    check(same(summary, read(directory, label+"-summary.json"))
          and same(report, obs["pilot_replay"]), "clock replay mismatch")
    anchor = clocks_legacy.anchor(obs, report)
    check(same({WORKER: anchor}, read(directory, label+"-anchors.json")), "anchor mismatch")
    check(anchor["width_ns"] <= GUARD, "selected clock interval wider than 50 ms")
    return dict(label=label, observed=len(packets), **anchor), packets


def assess(folder, worker_boot, pilot_boot, interval, created_ns):
    """Check raw bursts and return counts, limits and two inclusive interval functions.

    interval is the half-open worker invocation bracket. created_ns is the pilot
    creation receipt preceding the ON authorization request for this Pod.
    A zero during count is reported explicitly for the caller's eligibility check.
    """
    try:
        return _assess(Path(folder)/"clocks", worker_boot, pilot_boot, interval, created_ns)
    except (OSError, KeyError, TypeError, IndexError, AttributeError) as error:
        raise ValueError(f"incomplete clock records ({error})") from error


def _assess(directory, worker_boot, pilot_boot, interval, created_ns):
    check({f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in clocks_legacy.tool_files()} == TOOLS,
          "clock tool bytes differ from QCPU")
    left, right = interval
    check(uint(left) < uint(right), "empty worker interval")
    uint(created_ns)
    clocks = {"worker": Timeline(), "pilot": Timeline()}
    boots = {"worker": worker_boot, "pilot": pilot_boot}
    check(worker_boot != pilot_boot, "pilot and worker share a boot")
    hosts, rows, groups = {}, [], {}
    for label in phases(directory):
        row, groups[label] = burst(directory, label, clocks, hosts, boots)
        rows.append(row)
    check(groups["before"][-1][2] < left and groups["after"][0][1] >= right, "missing bracketing phases")
    worker_wall, pilot_wall = clocks["worker"].wall(), clocks["pilot"].wall()
    packets = [packet for group in groups.values() for packet in group]
    low = min(r["lower_ns"] for r in rows) - GUARD
    high = max(r["upper_ns"] for r in rows) + GUARD
    check(all(c-d <= high and b-a >= low for a, b, c, d in packets), "packet contradicts guarded offset")

    def project(pilot_ns):
        """Use strict inequalities for packet causality, preserving ties."""
        x = uint(pilot_ns)
        lo = max([0, x+low] + [c for a, b, c, d in packets if d < x])
        hi = min([x+high] + [b for a, b, c, d in packets if x < a])
        check(lo <= hi, "inconsistent projected pilot event")
        return [lo, hi]

    created = project(created_ns)
    check(created[0] <= left, "invocation precedes Pod creation")

    def bounds(issued_s, received_ns, uid):
        """A valid worker signature follows authorization and precedes its watch receipt."""
        check(type(uid) is str and uid and uint(received_ns) >= created_ns, "report receipt order or UID")
        lo = max(created[0], uint(issued_s)*NS-worker_wall[1]-GUARD)
        hi = project(received_ns)[1]
        check(lo <= hi, "empty signing interval")
        return [lo, hi]

    for row in rows:
        local = [(a, d) for a, b, c, d in groups[row["label"]] if left <= b <= c < right]
        row["during"] = len(local)
        row["during_full"] = sum(left <= project(a)[0] and project(d)[1] < right for a, d in local)
    return dict(samples=rows, offset_ns=[low, high], guard_ns=GUARD,
                worker_utc_offset_ns=worker_wall, pilot_utc_offset_ns=pilot_wall,
                during=sum(r["during"] for r in rows), during_full=sum(r["during_full"] for r in rows),
                project=project, bounds=bounds)
