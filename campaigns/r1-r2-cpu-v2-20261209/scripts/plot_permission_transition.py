#!/usr/bin/env python3
"""Plot the observed read outcomes of one Azure permission pilot."""
import argparse
from decimal import Decimal
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
matplotlib.rcParams["svg.hashsalt"] = "runtimeguard-permission-pilot"
import matplotlib.pyplot as plt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="path for the PDF or SVG output")
    args = parser.parse_args()
    verdict = json.loads((args.record / "independent-replay.json").read_text())
    rows = [json.loads(line) for line in
            (args.record / "qualification/transition-reads.jsonl").read_text().splitlines()]
    if not verdict["verified"] or verdict["formal"] or len(rows) != verdict["total_attempts"]:
        raise ValueError("Expected the independently checked pilot trace")
    origin = Decimal(rows[0]["worker_begin_uptime_s"])
    elapsed = [float(Decimal(row["worker_begin_uptime_s"]) - origin) for row in rows]

    fig, axis = plt.subplots(figsize=(7.1, 2.45), layout="constrained")
    for result, color, y, marker in ((True, "#157187", 1, "o"), (False, "#9d3e2f", 0, "x")):
        values = [t for t, row in zip(elapsed, rows) if row["probe"]["success"] == result]
        axis.scatter(values, [y] * len(values), color=color, marker=marker, s=12, linewidths=0.8, zorder=3)
    for phase in verdict["phases"]:
        window = phase["attempts"]
        start, end = elapsed[window[0] - 1], elapsed[window[-1] - 1]
        axis.axvspan(start, end, color="#546579", alpha=0.14, linewidth=0)
        axis.text((start + end) / 2, 1.21, f"Decision {phase['version']}",
                  ha="center", va="bottom", fontsize=8, color="#334155")

    axis.set(yticks=[0, 1], yticklabels=["EPERM", "Read succeeded"], ylim=(-0.23, 1.5),
             xlabel="Elapsed worker uptime since first attempt (s)")
    axis.spines[["top", "right", "left"]].set_visible(False)
    axis.tick_params(axis="y", length=0)
    axis.grid(axis="x", color="#e2e8f0", linewidth=0.7)
    metadata = {".svg": {"Date": None}, ".pdf": {"CreationDate": None, "ModDate": None}}
    fig.savefig(args.out, bbox_inches="tight", metadata=metadata.get(args.out.suffix))
    plt.close(fig)
    if args.out.suffix == ".svg":
        args.out.write_text("".join(line.rstrip() + "\n" for line in args.out.read_text().splitlines()))


if __name__ == "__main__":
    main()
