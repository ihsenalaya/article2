"""Reconcile local, monotonic E9 worker observations for one attempt."""
import json
import math
import statistics
from collections import Counter


NS = 10**9
COUNTERS = ("generated", "emitted", "dropped", "lsm_hook_entered")
OPERATIONS = ("offered", "attempted", "failed", "missed", "close_failed")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read_lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def natural(value):
    return type(value) is int and value >= 0


def describe(label, observations):
    """Nearest-rank sample quantiles of individual observations in this trial."""
    data = sorted(observations)
    check(data, f"no measurements for {label}")
    return {f"{label}_{k}": value for k, value in {
        "mean": statistics.mean(data), "min": data[0], "max": data[-1],
        "p50": data[math.ceil(0.50 * len(data)) - 1],
        "p99": data[math.ceil(0.99 * len(data)) - 1],
    }.items()}


def generator(plan, load, duration):
    demanded = plan["pods"]
    expected = {p["name"]: p["index"] for p in demanded}
    check(load["ok"] is True and len(expected) == len(demanded) > 0 and
          set(expected) == set(load["pods"]), "missing or unexpected generator records")
    totals, successful = Counter(), {}
    for name, index in expected.items():
        rec = load["pods"][name]
        check(rec["index"] == index and not rec["errors"] and rec["ready"] and
              rec["armed"] and rec["done"], f"{name}: generator incomplete")
        for field in ("population", "rate", "start_ns", "warmup_s", "duration_s", "tail_s"):
            check(rec["plan"][field] == plan[field], f"{name}: mismatched plan {field}")
        check(rec["plan"]["index"] == rec["armed"]["index"] == index, f"{name}: mismatched generator index")
        origin = plan["start_ns"] - plan["warmup_s"] * NS
        check(rec["armed"]["mono_ns"] <= rec["armed"]["origin_ns"] == origin,
              f"{name}: missing or late arming")
        seconds = rec["seconds"]
        check([r["second"] for r in seconds] == list(range(-plan["warmup_s"], duration + plan["tail_s"])),
              f"{name}: generator coverage")
        done = rec["done"]
        check(done["interrupted"] is False and done["completed_s"] == len(seconds)
              and done["mono_ns"] >= plan["start_ns"] + (duration+plan["tail_s"])*NS,
              f"{name}: interrupted generator")
        values = []
        for row in seconds:
            i = row["second"]
            phase = "warmup" if i < 0 else "measure" if i < duration else "tail"
            lo = plan["start_ns"] + i * NS
            check(row["phase"] == phase and row["start_ns"] == lo and row["end_ns"] == lo + NS,
                  f"{name}: phase or local clock mismatch")
            offset = (index - (i + plan["warmup_s"]) * plan["rate"]) % plan["population"]
            offered = max(0, 1 + (plan["rate"] - 1 - offset) // plan["population"])
            check(all(natural(row[k]) for k in OPERATIONS) and
                  row["attempted"] + row["missed"] == row["offered"] == offered and
                  row["failed"] <= row["attempted"] and
                  sum(row["errno_counts"].values()) == row["failed"],
                  f"{name}: operation accounting at {i}")
            if row["attempted"]:
                check(lo <= row["first_ns"] <= row["last_ns"] < lo + NS
                      and row["last_return_ns"] >= row["last_ns"], f"{name}: operation timing at {i}")
            if phase == "measure":
                totals.update({k: row[k] for k in OPERATIONS})
                values.append(row["attempted"] - row["failed"])
        check(all(done[k] == sum(s[k] for s in seconds) for k in OPERATIONS if k != "offered"),
              f"{name}: final operation count")
        successful[name] = values
    return expected, successful, totals


def stats(plan, summary, samples, load, duration):
    first, last = summary["before"], summary["after"]
    check(summary["ok"] is True and not summary["issues"] and summary["samples"] == len(samples),
          "resource sampler incomplete")
    warmup = plan["warmup_s"]
    check([r["second"] for r in samples] == list(range(-warmup, duration + plan["tail_s"] + 1)),
          "resource sample coverage")
    check(load["boot_id"] == first["boot_id"] == plan.get("boot_id", first["boot_id"]),
          "generator and sampler boots differ")
    check(first["end_ns"] < plan["start_ns"] - warmup * NS and first["phase"] == "before" and
          last["phase"] == "after", "missing outer resource samples")
    cpu_set = set(first["per_cpu"]["generated"])
    check(cpu_set, "empty per-CPU counters")
    previous = None
    for row in [first, *samples, last]:
        check(not row["errors"] and all(row[k] == first[k] for k in (
            "boot_id", "agent_pid", "agent_start_ticks", "agent_group", "map_id", "clk_tck", "n_cpu", "cpuset")),
              "resource sensor error or changed boot, agent, map or clock")
        check(row["mono_ns"] <= row["counter_start_ns"] <= row["end_ns"], "negative read time")
        for key in COUNTERS:
            parts = row["per_cpu"][key]
            check(set(parts) == cpu_set and all(map(natural, parts.values()))
                  and sum(parts.values()) == row["counters"][key], "per-CPU counter mismatch")
        if previous is not None:
            check(previous["end_ns"] < row["mono_ns"], "nonmonotonic resource samples")
            check(all(row["counters"][k] >= previous["counters"][k] for k in COUNTERS) and
                  row["agent"]["usage_usec"] >= previous["agent"]["usage_usec"],
                  "cumulative resource counter regressed")
        previous = row
    for row in samples:
        i = row["second"]
        phase = "warmup" if i < 0 else "measure" if i < duration else "tail" if i < duration + plan["tail_s"] else "end"
        check(row["scheduled_ns"] == plan["start_ns"] + i * NS and row["phase"] == phase, "wrong sample schedule")
        check(row["scheduled_ns"] <= row["mono_ns"] <= row["end_ns"] < row["scheduled_ns"] + NS,
              "resource sample outside its second")
    start, stop = samples[warmup], samples[warmup + duration]
    span = (stop["mono_ns"] - start["mono_ns"]) / NS
    jiffies = [b-a for a, b in zip(start["jiffies"][:8], stop["jiffies"][:8])]
    check(len(jiffies) == 8 and sum(jiffies) > 0 and start["clk_tck"] > 0, "missing CPU ticks")
    busy = sum(jiffies) - jiffies[3] - jiffies[4]
    cpu_us = stop["agent"]["usage_usec"] - start["agent"]["usage_usec"]
    totals = Counter(agent_cpu_cores=cpu_us/(span*1e6), agent_cpu_us=cpu_us,
                     node_cpu_cores=busy/(span*start["clk_tck"]),
                     node_cpu_s=busy/start["clk_tck"], node_total_cpu_s=sum(jiffies)/start["clk_tck"])
    low = (stop["counter_start_ns"] - start["end_ns"])/NS
    high = (stop["end_ns"] - start["counter_start_ns"])/NS
    for key in COUNTERS:
        delta = stop["counters"][key] - start["counters"][key]
        totals[key] = delta
        totals[key+"_s"] = delta * 2 / (low + high)
        totals[key+"_s_low"] = delta / high
        totals[key+"_s_high"] = delta / low
        totals["full_"+key] = last["counters"][key] - first["counters"][key]
    # A live per-CPU read is not atomic. Keep residuals visible, even when
    # the quiescent before/after identity holds.
    for prefix in ("", "full_"):
        residual = totals[prefix+"generated"] - totals[prefix+"emitted"] - totals[prefix+"dropped"]
        totals[prefix+"counter_residual"] = residual
        totals[prefix+"abs_counter_residual"] = abs(residual)
    window = samples[warmup:warmup+duration]
    agent = [r["agent"]["mem"]/(1024**2) for r in window]
    node = [(r["mem_kb"]["MemTotal"]-r["mem_kb"]["MemAvailable"])/1024 for r in window]
    check(min(agent) >= 0 and min(node) >= 0, "invalid memory samples")
    return totals, agent, node


def resources(folder, nodes, duration=180):
    """Return scalar metrics and the set of names active in every measurement second.

    All calculations use each worker's own start time. Combine rates and
    corresponding window-relative bins, never absolute monotonic timestamps.
    """
    check(nodes in (["a"], ["a", "b"]) and type(duration) is int and duration > 0, "bad worker scope")
    expected, successful, metrics = {}, {}, Counter()
    cycles, agent_mem, node_mem, bounds = [], [], [], []
    common = None
    for worker in nodes:
        def path(name):
            return folder / f"{worker}-{name}"
        plan = json.loads(path("plan.json").read_bytes())
        config = tuple(plan[k] for k in ("population", "rate", "warmup_s", "duration_s", "tail_s"))
        check((common is None or common == config) and plan["duration_s"] == duration,
              "worker plans differ or wrong duration")
        common = config
        load = json.loads(path("load.json").read_bytes())
        names, values, counts = generator(plan, load, duration)
        check(set(names).isdisjoint(expected), "duplicate Pod name across workers")
        expected.update(names)
        successful.update(values)
        metrics.update(counts)
        samples = read_lines(path("stats.jsonl"))
        summary = json.loads(path("summary.json").read_bytes())
        usage, agent, node = stats(plan, summary, samples, load, duration)
        metrics.update(usage)
        bounds.extend(r["end_ns"] - r["scheduled_ns"] for r in samples if r["second"] in (0, duration))
        agent_mem.append(agent)
        node_mem.append(node)
        start = plan["start_ns"]
        end = start + duration * NS
        records = read_lines(path("cycles.jsonl"))
        check(all(natural(r["api_calls"]) and natural(r["duration_ns"]) and r["duration_ns"] > 0 and
                  natural(r["end_ns"]) for r in records), "malformed agent cycle")
        check(all(a["end_ns"] < b["end_ns"] for a, b in zip(records, records[1:])), "agent cycle order")
        selected = [r for r in records if start <= r["end_ns"] < end]
        check(selected, f"{worker}: no agent cycle ending in measurement window")
        cycles.extend(selected)
        before = records[0]["end_ns"] < start
        after = records[-1]["end_ns"] >= end
        leading_gap = (selected[0]["end_ns"] - start)/1e6
        trailing_gap = (end - selected[-1]["end_ns"])/1e6
        metrics["workers_with_cycle_before"] += int(before)
        metrics["workers_with_cycle_after"] += int(after)
        metrics["workers_with_cycle_brackets"] += int(before and after)
        metrics["max_first_cycle_lag_ms"] = max(metrics["max_first_cycle_lag_ms"], leading_gap)
        metrics["max_last_cycle_gap_ms"] = max(metrics["max_last_cycle_gap_ms"], trailing_gap)
        if len(nodes) > 1:
            local = dict(node_cpu_cores=usage["node_cpu_cores"], agent_cpu_cores=usage["agent_cpu_cores"],
                         node_mem_mib=statistics.mean(node), agent_mem_mib=statistics.mean(agent),
                         node_peak_mem_mib=max(node), agent_peak_mem_mib=max(agent),
                         offered_ops_s=counts["offered"]/duration,
                         achieved_ops_s=(counts["attempted"]-counts["failed"])/duration,
                         successful_pods_every_second=sum(min(v) > 0 for v in values.values()),
                         agent_cycles=len(selected),
                         cycle_before=int(before), cycle_after=int(after),
                         first_cycle_lag_ms=leading_gap, last_cycle_gap_ms=trailing_gap,
                         api_calls_per_cycle=statistics.mean(c["api_calls"] for c in selected),
                         cycle_ms_mean=statistics.mean(c["duration_ns"] for c in selected)/1e6,
                         generated=usage["generated"], emitted=usage["emitted"], dropped=usage["dropped"])
            metrics.update({f"{worker}_{k}": value for k, value in local.items()})

    population, rate = common[:2]
    check(len(expected) == population and sorted(expected.values()) == list(range(population)),
          "incomplete global generator index")
    check(metrics["offered"] == rate*duration, "offered operations differ from the frozen plan")
    active = {name for name, values in successful.items() if min(values) > 0}
    achieved = metrics["attempted"] - metrics["failed"]
    # No optional quantity is replaced by a zero when its denominator vanishes.
    report = {k+"_ops" if k in OPERATIONS else k: value for k, value in metrics.items()}
    report.update(workers=len(nodes), max_boundary_lag_ms=max(bounds)/1e6,
                  offered_ops_s=metrics["offered"]/duration,
                  attempted_ops_s=metrics["attempted"]/duration, achieved_ops_s=achieved/duration,
                  achieved_ops=achieved, successful_pods_every_second=len(active),
                  agent_cycles=len(cycles), api_calls=sum(c["api_calls"] for c in cycles),
                  node_busy_fraction=metrics["node_cpu_s"]/metrics["node_total_cpu_s"])
    if achieved:
        report["agent_cpu_us_per_op"] = metrics["agent_cpu_us"]/achieved
        report["node_cpu_us_per_op"] = metrics["node_cpu_s"]*1e6/achieved
    if metrics["generated"]:
        report["lost_fraction"] = metrics["dropped"]/metrics["generated"]
    report["api_calls_per_cycle"] = report["api_calls"]/len(cycles)
    report.update(describe("cycle_ms", (r["duration_ns"]/1e6 for r in cycles)))
    report.update(describe("pod_ops_s", (sum(v)/duration for v in successful.values())))
    report.update(describe("aggregate_ops_s", (sum(v) for v in zip(*successful.values()))))
    for name, observed in (("agent", agent_mem), ("node", node_mem)):
        per_bin = [sum(v) for v in zip(*observed)]
        report[name+"_mem_mib"] = statistics.mean(per_bin)
        report[name+"_peak_mem_mib"] = max(per_bin)
    return report, active
