#!/usr/bin/env python3
"""Plot measured throughput from the independently replayed reference pilot."""
import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with args.csv.open(newline="") as stream:
        values = list(csv.DictReader(stream))
    if not values:
        raise ValueError("the reference throughput CSV is empty")
    edges = [int(row["window_start_s"]) for row in values] + [int(values[-1]["window_end_s"])]
    completed = [float(row["completed_ops_per_second"]) for row in values]
    offered = {float(row["configured_aggregate_ops_per_second"]) for row in values}
    if sorted(set(edges)) != edges or len(offered) != 1:
        raise ValueError("expected ordered reference bins and a constant offered rate")

    fig, axis = plt.subplots(figsize=(6.8, 2.8), layout="constrained")
    target = offered.pop()
    axis.stairs(completed, edges, color="#126782", linewidth=1.6, baseline=None, label="Completed")
    axis.axhline(target, color="#8f4426", linewidth=1, linestyle=(0, (3, 3)), label="Offered")
    axis.set(xlim=(edges[0], edges[-1]), ylim=(0, 1.15 * max([target, *completed])),
             xlabel="Elapsed measurement time on the worker (s)", ylabel="Operations/s")
    axis.spines[["top", "right"]].set_visible(False)
    axis.grid(axis="y", color="#e2e8f0", linewidth=0.7)
    axis.legend(loc="lower right", frameon=False, ncol=2)
    metadata = {".pdf": {"CreationDate": None, "ModDate": None}}
    fig.savefig(args.out, dpi=220, metadata=metadata.get(args.out.suffix))
    plt.close(fig)


if __name__ == "__main__":
    main()
