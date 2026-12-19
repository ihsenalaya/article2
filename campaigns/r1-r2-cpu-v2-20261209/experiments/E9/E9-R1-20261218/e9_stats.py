#!/usr/bin/env python3
"""Reconcile E9 attempts with the frozen roster and summarize independent trials."""
import argparse
import csv
import hashlib
import io
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path


COUNTS = ("active_pods", "signed_pods")
RATIOS = ("active_fraction", "signed_fraction")
META = ("attempt", "input_line", "status", "finished", "reason", "missing_required")
# Student t critical values at 0.975 for df 1..30. E9 normally uses df 2 or 4.
T975 = (
    None, 12.706205, 4.302653, 3.182446, 2.776445, 2.570582, 2.446912,
    2.364624, 2.306004, 2.262157, 2.228139, 2.200985, 2.178813, 2.160369,
    2.144787, 2.131450, 2.119905, 2.109816, 2.100922, 2.093024, 2.085963,
    2.079614, 2.073873, 2.068658, 2.063899, 2.059539, 2.055529, 2.051831,
    2.048407, 2.045230, 2.042272,
)


def check(ok, error):
    if not ok:
        raise ValueError(error)


def label(value):
    return isinstance(value, str) and value != "" and value == value.strip()


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def read_plan(data):
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""))
    fields = reader.fieldnames or []
    check(len(set(fields)) == len(fields) and all(map(label, fields)), "bad roster header")
    check({"slot", "condition", "repeat", "pods"} <= set(fields), "incomplete roster header")
    check(set(fields).isdisjoint(META + COUNTS + RATIOS), "reserved roster column")
    slots, repeats, population = {}, set(), {}
    for row in reader:
        check(None not in row and None not in row.values(), f"bad CSV row {reader.line_num}")
        slot, cond = row["slot"], row["condition"]
        check(label(slot) and label(cond) and slot not in slots, f"bad or duplicate slot {slot}")
        key = (cond, int(row["repeat"]))
        check(key[1] > 0 and key not in repeats, f"bad or duplicate repeat {key}")
        pods = int(row["pods"])
        check(pods > 0 and population.setdefault(cond, pods) == pods, f"mixed population in {cond}")
        repeats.add(key)
        slots[slot] = row
    check(slots, "empty roster")
    return fields, slots


def read_attempts(data, plan, reserved):
    history = defaultdict(list)
    seen = set()
    for line, raw in enumerate(data.decode("utf-8-sig").splitlines(), 1):
        record = json.loads(raw, object_pairs_hook=unique)
        check(isinstance(record, dict), f"expected object at line {line}")
        slot, name, status = (record.get(k) for k in ("slot", "attempt", "status"))
        check(label(slot) and slot in plan, f"unplanned slot {slot}")
        check(label(name) and name not in seen, f"bad or duplicate attempt at line {line}")
        check(not history[slot] or history[slot][-1]["status"] == "invalid",
              f"retry of an evaluable slot {slot}")
        seen.add(name)
        reason = record.get("reason", "")
        finished = record.get("finished", True)
        check(isinstance(reason, str) and type(finished) is bool, f"bad attempt metadata in {name}")
        check((status == "ok" and finished) or (status == "invalid" and reason.strip()),
              f"unknown status, unfinished success or unexplained exclusion in {name}")
        metrics = record.get("metrics", {})
        check(isinstance(metrics, dict) and reserved.isdisjoint(metrics), f"bad metric keys in {name}")
        for key, value in metrics.items():
            check(label(key) and (value is None or
                  (type(value) in (float, int) and math.isfinite(value))),
                  f"non-numeric metric {key} in {name}")
        active, signed = (metrics.get(k) for k in COUNTS)
        pods = int(plan[slot]["pods"])
        if status == "ok":
            for value in (active, signed):
                check(value is None or (type(value) is int and 0 <= value <= pods),
                      f"invalid UID count in {name}")
            if active is not None:
                metrics["active_fraction"] = active / pods
                if signed is not None:
                    check(signed <= active, f"signed UID count exceeds active count in {name}")
                    if active:
                        metrics["signed_fraction"] = signed / active
        history[slot].append(dict(metrics, attempt=name, input_line=line, status=status,
                                  finished=finished, reason=reason))
    return history


def describe(values):
    """Unweighted observations. Each input is a single distinct trial."""
    n = len(values)
    if not n:
        return {}
    mean = statistics.mean(values)
    result = dict(mean=mean, minimum=min(values), median=statistics.median(values), maximum=max(values))
    if n > 1:
        sd = statistics.stdev(values)
        half = T975[min(n - 1, 30)] * sd / math.sqrt(n)
        result.update(sd=sd, mean_ci95_low=mean - half, mean_ci95_high=mean + half)
    return result


def write_rows(path, fields, rows):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def analyze(roster, attempts, out, require=()):
    plan_data, attempt_data = roster.read_bytes(), attempts.read_bytes()
    fields, plan = read_plan(plan_data)
    reserved = set(fields + list(META + RATIOS))
    required = set(COUNTS).union(require)
    check(all(map(label, required)) and reserved.isdisjoint(required), "bad required metric names")
    history = read_attempts(attempt_data, plan, reserved)
    metrics = required.union(RATIOS)
    trials, groups, missing, excluded = [], defaultdict(list), [], []
    for slot, config in plan.items():
        group = groups[config["condition"]]
        rows = history[slot]
        if not rows:
            missing.append(slot)
            trials.append(dict(config, status="unattempted"))
            group.append(None)
            continue
        accepted = None
        for row in rows:
            metrics.update(set(row).difference(META))
            if row["status"] == "ok":
                absent = sorted(key for key in required if row.get(key) is None)
                if absent:
                    row.update(status="incomplete", missing_required=",".join(absent))
                else:
                    accepted = row
            if row["status"] != "ok":
                excluded.append({"slot": slot, **{key: row.get(key) for key in META}})
            trials.append({**config, **row})
        if accepted is None:
            missing.append(slot)
        group.append(accepted)

    metrics = sorted(metrics)
    stats = []
    coverage = {}
    for condition, rows in groups.items():
        good = [row for row in rows if row is not None]
        counts = dict(planned=len(rows), evaluable=len(good), missing=len(rows) - len(good))
        coverage[condition] = counts
        for key in metrics:
            measured = [row for row in good if row.get(key) is not None]
            stats.append(dict(condition=condition, metric=key, **counts, n=len(measured),
                              absent_or_undefined=len(good) - len(measured),
                              attempts=json.dumps([r["attempt"] for r in measured]),
                              **describe([r[key] for r in measured])))

    unattempted = [s for s in plan if not history[s]]
    launched = sum(len(rows) for rows in history.values())
    report = dict(complete=not missing, planned=len(plan), attempted_slots=len(plan)-len(unattempted),
                  launched_attempts=launched, finished_attempts=sum(bool(r.get("finished")) for r in trials),
                  retry_attempts=launched-len(plan)+len(unattempted),
                  evaluable_slots=len(plan)-len(missing), missing_slots=missing,
                  unattempted_slots=unattempted, excluded_attempts=excluded, by_condition=coverage,
                  required_metrics=sorted(required), roster_sha256=hashlib.sha256(plan_data).hexdigest(),
                  attempts_sha256=hashlib.sha256(attempt_data).hexdigest())
    out.mkdir(parents=True, exist_ok=False)
    write_rows(out / "trials.csv", fields + list(META) + metrics, trials)
    write_rows(out / "stats.csv", [
        "condition", "metric", "planned", "evaluable", "missing", "n", "absent_or_undefined",
        "minimum", "median", "maximum", "mean", "sd", "mean_ci95_low", "mean_ci95_high", "attempts"
    ], stats)
    with (out / "coverage.json").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("roster", "attempts", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--require", default="", help="additional comma-separated required metric names")
    args = parser.parse_args()
    try:
        report = analyze(args.roster, args.attempts, args.out,
                         args.require.split(",") if args.require else [])
    except (ValueError, OSError, csv.Error, ArithmeticError) as exc:
        parser.exit(1, f"Cannot analyze E9 records: {exc}\n")
    print(f"{report['evaluable_slots']}/{report['planned']} evaluable. See {args.out / 'coverage.json'}")
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
