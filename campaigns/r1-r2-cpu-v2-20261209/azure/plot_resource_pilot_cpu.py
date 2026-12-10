#!/usr/bin/env python3
"""Plot measured guest active CPU by node for the descriptive Azure pilots."""
import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROLES = ("active-worker", "second-worker", "control-plane", "pilot")
STYLES = {
    "reference": ("Reference", "#155e75"),
    "tetragon": ("Tetragon", "#934619"),
    "runtimeguard": ("RuntimeGuard", "#674091"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with args.csv.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    data = {(row["condition"], row["node_role"]): float(row["cpu_active_seconds"]) for row in rows}
    conditions = [condition for condition in STYLES if any((condition, role) in data for role in ROLES)]
    if not conditions or len(data) != len(rows) or len(data) != len(ROLES) * len(conditions):
        raise ValueError("The chart requires four distinct guest measurements for each included condition")
    figure, axis = plt.subplots(figsize=(7.1, 3.35), layout="constrained")
    width = 0.7 / len(conditions)
    for index, condition in enumerate(conditions):
        label, color = STYLES[condition]
        positions = [slot + (index - (len(conditions) - 1) / 2) * width for slot in range(len(ROLES))]
        values = [data[condition, role] for role in ROLES]
        bars = axis.bar(positions, values, width=width * 0.9, color=color, label=label)
        axis.bar_label(bars, fmt="%.1f", padding=2, fontsize=8)
    axis.set_xticks(range(len(ROLES)), ("Active worker", "Second worker", "Control plane", "Pilot"))
    axis.set(ylabel="Guest active CPU (s)", ylim=(0, max(data.values()) * 1.22),
             title="One Azure pilot window per condition")
    axis.grid(axis="y", color="#e2e8f0", linewidth=0.7)
    axis.set_axisbelow(True)
    axis.spines[["top", "right"]].set_visible(False)
    axis.legend(loc="upper right", frameon=False, ncol=len(conditions), fontsize=9)
    metadata = {".pdf": {"CreationDate": None, "ModDate": None}}
    figure.savefig(args.out, dpi=220, metadata=metadata.get(args.out.suffix))
    plt.close(figure)


if __name__ == "__main__":
    main()
