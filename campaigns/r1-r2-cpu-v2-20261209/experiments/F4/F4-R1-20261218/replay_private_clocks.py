#!/usr/bin/env python3
"""Replay private timestamp intervals without assuming symmetric network delays."""
import argparse
import json
from pathlib import Path


def summarize(source):
    output = {"reference": source["reference"], "interval_unit": "nanoseconds", "nodes": {}}
    for observation in source["observations"]:
        if "error" in observation:
            output["nodes"][observation["node"]] = {"error": observation["error"]}
            continue
        rows = [row for row in observation["samples"] if row["status"] == "observed"]
        report = {"observed_exchanges": len(rows), "requested_exchanges": len(observation["samples"]),
                  "before_workload": not (observation["workload_created_before_probes"]
                                          or observation["workload_created_after_probes"])}
        for clock in ("realtime_ns", "monotonic_ns"):
            brackets = []
            for row in rows:
                t1, t2, t3, t4 = (row[point][clock] for point in ("t1", "t2", "t3", "t4"))
                lo, hi = t3 - t4, t2 - t1
                if lo <= hi and t4 >= t1 and t3 >= t2:
                    brackets.append((hi - lo, row["sample"], lo, hi))
            if brackets:
                width, index, lower, upper = min(brackets)
                report[clock] = {"sample": index, "lower": lower, "upper": upper, "width": width,
                                 "usable_exchanges": len(brackets)}
        report["max_observed_client_clock_interval_difference_ns"] = max((
            abs((row["t4"]["realtime_ns"] - row["t1"]["realtime_ns"]) -
                (row["t4"]["monotonic_ns"] - row["t1"]["monotonic_ns"])) for row in rows), default=None)
        report["max_observed_responder_clock_interval_difference_ns"] = max((
            abs((row["t3"]["realtime_ns"] - row["t2"]["realtime_ns"]) -
                (row["t3"]["monotonic_ns"] - row["t2"]["monotonic_ns"])) for row in rows), default=None)
        output["nodes"][observation["node"]] = report
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with args.out.open("x") as stream:
        json.dump(summarize(json.loads(args.record.read_text())), stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
