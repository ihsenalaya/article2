#!/usr/bin/env python3
"""Build a print-ready historical figure from the reconstructed CSVs."""
import csv
from pathlib import Path
import random
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DIRECTORY = Path(__file__).resolve().parents[1] / "historical"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "pdf.fonttype": 42,
    "axes.spines.top": False, "axes.spines.right": False,
})
fig, (a, b) = plt.subplots(1, 2, figsize=(7.1, 2.85), layout="constrained")
with (DIRECTORY / "a3-observations.csv").open() as f:
    rows = list(csv.DictReader(f))
with (DIRECTORY / "a3-summary.csv").open() as f:
    summary = list(csv.DictReader(f))
rng = random.Random(20261209)
for index, group in enumerate(summary):
    concurrency = group["concurrency"]
    observed = sorted(float(r["delta_pr_ms"]) for r in rows
                      if r["condition"] == "a3-concurrency-" + concurrency and r["delta_pr_ms"])
    if len(observed) != int(group["n_with_delta_pr"]):
        raise ValueError(f"A3 denominator mismatch for concurrency {concurrency}")
    dots = [index + rng.uniform(-.19, .19) for _ in observed]
    a.scatter(dots, observed, s=8, alpha=.34, color="#25718A", linewidths=0, rasterized=False)
    a.plot([index-.19, index+.19], [float(group["median_ms"])]*2, color="#222222", lw=1.6)
a.set_yscale("log")
a.set_xticks(range(len(summary)), [f'{r["concurrency"]}\n{r["n_with_delta_pr"]}/{r["n_total"]}' for r in summary])
a.set_xlabel("Concurrent submissions\n(measured / attempted)")
a.set_ylabel("Policy ready to release (ms)")
a.set_title("(a) A3 startup", loc="left")
a.grid(axis="y", alpha=.2)
with (DIRECTORY / "e4-activity.csv").open() as f:
    e4 = list(csv.DictReader(f))
x = list(range(len(e4)))
b.bar([i-.18 for i in x], [int(r["n_evidence"]) for r in e4], width=.33,
      color="#A1CAD5", label="Evidence objects")
bars = b.bar([i+.18 for i in x], [int(r["n_evidence_with_nonzero_behavior"]) for r in e4],
             width=.33, color="#24667E", label="Nonzero behavior")
b.bar_label(bars, padding=2, fontsize=8)
b.set_xticks(x, [f"{i+1}" for i in x])
b.set_xlabel("Independent repetition")
b.set_ylabel("Objects (count)")
b.set_ylim(0, 130)
b.set_title("(b) E4 evidence and activity", loc="left")
b.legend(frameon=False, loc="upper left", fontsize=8, ncol=2, columnspacing=.8, handlelength=1)
fig.savefig(DIRECTORY / "historical-a3-e4.pdf", metadata={"CreationDate": None, "ModDate": None})
fig.savefig(DIRECTORY / "historical-a3-e4.png", dpi=450)
