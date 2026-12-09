#!/usr/bin/env python3
"""Plot descriptive mixed-batch wall-time distributions from verified pilot records."""
import argparse
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, LogLocator, NullLocator, PercentFormatter

from summarize_candidate_load import completed_batch_durations, inputs

STYLES = {
    "reference": ("Reference", "#155e75", "-"),
    "tetragon": ("Tetragon", "#934619", "--"),
    "runtimeguard": ("RuntimeGuard", "#674091", "-."),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--protected", type=Path, required=True)
    parser.add_argument("--tetragon", type=Path, help="directory of a verified comparator retry")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    base = inputs(args.reference, "reference")
    figure, axes = plt.subplots(1, 2, layout="constrained", figsize=(7.1, 3.2))
    limits = []
    tail_limits = []
    for condition, source in (
        ("reference", args.reference),
        ("tetragon", args.tetragon or args.protected),
        ("runtimeguard", args.protected),
    ):
        if inputs(source, condition) != base:
            raise ValueError(f"{condition}: the manifest differs from the reference workload")
        filename = "replay.json" if condition == "reference" else f"{condition}-replay.json"
        replay = json.loads((source / filename).read_text())
        if replay["formal"] or not replay["valid"] or not replay["azure_deallocation_verified"]:
            raise ValueError(f"{condition}: expected a verified descriptive replay")
        _, values = completed_batch_durations(source, condition, replay)
        times = sorted(values)
        if not times or times[0] <= 0:
            raise ValueError(f"{condition}: expected positive completed batch times")
        limits.extend((times[0], times[-1]))
        tail_limits.append(times[math.ceil(0.90 * len(times)) - 1])
        ranks = [index / len(times) for index in range(1, len(times) + 1)]
        label, color, dash = STYLES[condition]
        if condition == "tetragon" and args.tetragon:
            label += " (retry)"
        for axis in axes:
            axis.step(times, ranks, where="post", label=label, color=color, linestyle=dash, linewidth=1.5)
    for axis, lower, lower_x in zip(axes, (0, 0.9), (min(limits), min(tail_limits))):
        axis.set(xscale="log", xlim=(lower_x * 0.95, max(limits) * 1.05), ylim=(lower, 1.005),
                 xlabel="Wall time per completed batch (ms)")
        axis.xaxis.set_major_locator(LogLocator(base=10, subs=(1, 1.5, 2, 3, 5)))
        axis.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
        axis.xaxis.set_minor_locator(NullLocator())
        axis.yaxis.set_major_formatter(PercentFormatter(1, decimals=0))
        axis.spines[["top", "right"]].set_visible(False)
        axis.grid(axis="y", color="#e2e8f0", linewidth=0.7)
    axes[0].set_ylabel("Cumulative share of completed batches")
    axes[0].legend(loc="lower right", frameon=False, fontsize=8)
    axes[1].set_title("Upper 10%", fontsize=10)
    figure.suptitle("One Azure pilot window per condition", fontsize=11)
    metadata = {".pdf": {"CreationDate": None, "ModDate": None}}
    figure.savefig(args.out, dpi=220, metadata=metadata.get(args.out.suffix))
    plt.close(figure)


if __name__ == "__main__":
    main()
