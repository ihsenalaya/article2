#!/usr/bin/env python3
"""Compute worker-stratified paired differences for the frozen block-3 order."""
import argparse
from collections import Counter, defaultdict
import csv
import json
import math
from pathlib import Path
import random
import statistics

CONDITIONS = ("reference", "tetragon", "runtimeguard")
CONTRASTS = (("tetragon", "reference"), ("runtimeguard", "reference"), ("runtimeguard", "tetragon"))


def quantile(values, q):
    position = (len(values)-1)*q
    lower = int(position)
    upper = min(lower+1, len(values)-1)
    return values[lower] + (values[upper]-values[lower])*(position-lower)


def summarize(by_worker, rng, draws):
    total = sum(len(v) for v in by_worker.values())
    if not total:
        return {"n": 0, "mean": None, "ci95_low": None, "ci95_high": None}
    means = sorted(sum(sum(rng.choices(v, k=len(v))) for v in by_worker.values())/total
                   for _ in range(draws))
    flat = [value for worker in by_worker.values() for value in worker]
    return {"n": total, "n_by_worker": {w: len(v) for w, v in by_worker.items()},
            "mean": statistics.mean(flat), "median": statistics.median(flat),
            "ci95_low": quantile(means, .025), "ci95_high": quantile(means, .975)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--order", type=Path, required=True, help="frozen CSV from paired_order.py")
    parser.add_argument("--measurements", type=Path, required=True, help="normalized measured rows as JSONL")
    parser.add_argument("--metric", required=True, help="one consistently defined numeric field in metrics")
    parser.add_argument("--unit", required=True, help="declared unit for the selected metric")
    parser.add_argument("--seed", type=int, required=True, help="seed for resampling within workers")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    blocks = defaultdict(dict)
    keys = set()
    with args.order.open() as handle:
        for row in csv.DictReader(handle):
            b, worker, condition = row["block_id"], row["worker"], row["condition"]
            if condition not in CONDITIONS or condition in blocks[b]:
                raise ValueError(f"{b}: invalid or duplicate condition {condition}")
            blocks[b][condition] = row
            keys.add((b, worker, condition))
    workers = Counter()
    for block, conditions in blocks.items():
        hosts = {r["worker"] for r in conditions.values()}
        slots = {r["order"] for r in conditions.values()}
        if (set(conditions) != set(CONDITIONS) or len(hosts) != 1
                or slots != {"1", "2", "3"}):
            raise ValueError(f"{block}: expected three distinct conditions on one worker")
        if any((r["stabilization_s"], r["measurement_s"]) != ("60", "180") for r in conditions.values()):
            raise ValueError(f"{block}: expected the required stabilization and measurement windows")
        workers.update(hosts)
    if sorted(workers.values()) != [15, 15]:
        raise ValueError("the primary comparison requires 15 blocks per worker")

    by_key = {}
    with args.measurements.open() as handle:
        for line in handle:
            row = json.loads(line)
            key = row["block_id"], row["worker"], row["condition"]
            if key not in keys or key in by_key:
                raise ValueError(f"unplanned or duplicate row {key}")
            if row["status"] not in ("valid", "excluded", "invalid"):
                raise ValueError(f"unknown status for {key}")
            if row["status"] != "valid" and not row.get("reason"):
                raise ValueError(f"missing recorded reason for {key}")
            if not row.get("raw_ref"):
                raise ValueError(f"missing raw-data reference for {key}")
            by_key[key] = row

    output = {"metric": args.metric, "unit": args.unit, "n_planned_blocks": 30,
              "bootstrap_seed": args.seed, "bootstrap_draws": 10000,
              "bootstrap_unit": "complete same-worker block, stratified by worker",
              "included_blocks": [], "incomplete_blocks": [], "contrasts": {}}
    outcomes = {pair: defaultdict(list) for pair in CONTRASTS}
    for block, planned in sorted(blocks.items()):
        worker = planned["reference"]["worker"]
        problems, values, refs = {}, {}, {}
        for condition in CONDITIONS:
            row = by_key.get((block, worker, condition))
            if row is None:
                problems[condition] = {"status": "missing"}
                continue
            refs[condition] = row["raw_ref"]
            if row["status"] != "valid":
                problems[condition] = {"status": row["status"], "reason": row["reason"]}
                continue
            value = row.get("metrics", {}).get(args.metric)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                problems[condition] = {"status": "metric_unavailable"}
            else:
                values[condition] = value
        entry = {"block_id": block, "worker": worker, "raw_refs": refs}
        if problems:
            output["incomplete_blocks"].append({**entry, "conditions": problems})
            continue
        differences = {f"{a}_minus_{b}": values[a] - values[b] for a, b in CONTRASTS}
        for a, b in CONTRASTS:
            outcomes[(a, b)][worker].append(differences[f"{a}_minus_{b}"])
        output["included_blocks"].append({**entry, "differences": differences})
    rng = random.Random(args.seed)
    for (a, b), values in outcomes.items():
        output["contrasts"][f"{a}_minus_{b}"] = summarize(values, rng, output["bootstrap_draws"])
    output["complete"] = not output["incomplete_blocks"]
    with args.out.open("x") as handle:
        json.dump(output, handle, indent=2, allow_nan=False)
        handle.write("\n")
    if not output["complete"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
