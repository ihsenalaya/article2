"""Replay A3 private clock bursts and attribute worker timestamps to local windows."""
import hashlib
import json
from pathlib import Path
from uuid import UUID

import clocks_legacy
import replay_private_clocks

WORKER = "runtimeguard-worker-a"
PILOT = "runtimeguard-pilot"
GUARD = 50_000_000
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
    if "planned_start_ns" in obs:
        check(uint(obs["planned_start_ns"]) <= packets[0][0], "probe precedes planned start")
    summary = replay_private_clocks.summarize(src)
    report = summary["nodes"][WORKER]
    check(same(summary, read(directory, label+"-summary.json"))
          and same(report, obs["pilot_replay"]), "clock replay mismatch")
    anchor = clocks_legacy.anchor(obs, report)
    check(same({WORKER: anchor}, read(directory, label+"-anchors.json")), "anchor mismatch")
    check(anchor["width_ns"] <= GUARD, "selected clock interval wider than 50 ms")
    a, d = anchor.pop("pilot_window_ns")
    return dict(label=label, requested=len(obs["samples"]), observed=len(packets),
                timeouts=len(obs["samples"])-len(packets), pilot_send_ns=a, pilot_reply_ns=d,
                worker_first_ns=packets[0][1], worker_last_ns=packets[-1][2], **anchor), packets


def assess(folder, windows, worker_boot, pilot_boot):
    """Return one flat record per phase for the series of ordered local [start, end) intervals."""
    check(isinstance(windows, (list, tuple)) and len(windows) == 1, "one series required")
    last = 0
    for pair in windows:
        check(isinstance(pair, (list, tuple)) and len(pair) == 2, "invalid window")
        left, right = pair
        check(last <= uint(left) < uint(right), "empty, unordered or overlapping windows")
        last = right
    return _read_all(folder, ("before", "during", "after"), windows, worker_boot, pilot_boot)


def check_burst(folder, label, worker_boot, pilot_boot):
    """Check one standalone campaign burst. No measurement overlap is required."""
    check(label in ("admission", "closure"), "invalid standalone clock label")
    return _read_all(folder, (label,), (), worker_boot, pilot_boot)[0]


def _read_all(folder, labels, windows, worker_boot, pilot_boot):
    try:
        directory = Path(folder)/"clocks"
        check(directory.is_dir() and not directory.is_symlink(), "missing clock folder")
        check({f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in clocks_legacy.tool_files()} == TOOLS,
              "clock tool bytes differ from QCPU")
        check(worker_boot != pilot_boot, "pilot and worker share a boot")
        clocks = {"worker": Timeline(), "pilot": Timeline()}
        boots = {"worker": worker_boot, "pilot": pilot_boot}
        hosts, rows, packets = {}, [], []
        for label in labels:
            row, group = burst(directory, label, clocks, hosts, boots)
            counts = [sum(left <= b <= c < right for _, b, c, _ in group)
                      for left, right in windows] if windows else [0]
            row.update(during=sum(counts), covered_positions=sum(n > 0 for n in counts))
            row.update({f"position_{i}": n for i, n in enumerate(counts, 1)})
            if label == "before":
                check(row["worker_last_ns"] < windows[0][0], "before burst reaches measurement")
            if label == "after":
                check(row["worker_first_ns"] >= windows[-1][1], "after burst precedes block end")
            if label == "during":
                check(row["during"] > 0, "no complete worker exchange in any measurement")
            rows.append(row)
            packets.extend(group)
        worker_low, worker_high = clocks["worker"].wall()
        pilot_low, pilot_high = clocks["pilot"].wall()
        low = min(r["lower_ns"] for r in rows) - GUARD
        high = max(r["upper_ns"] for r in rows) + GUARD
        check(all(c-d <= high and b-a >= low for a, b, c, d in packets), "packet contradicts guarded offset")
        for i, row in enumerate(rows):
            row.update(worker_wall_span_ns=worker_high-worker_low, pilot_wall_span_ns=pilot_high-pilot_low,
                       delta_lower_ns=row["lower_ns"]-rows[0]["upper_ns"] if i else 0,
                       delta_upper_ns=row["upper_ns"]-rows[0]["lower_ns"] if i else 0)
        return rows
    except (OSError, KeyError, TypeError, IndexError, AttributeError) as error:
        raise ValueError(f"incomplete clock records ({error})") from error
