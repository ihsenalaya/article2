#!/usr/bin/env python3
"""Render the two E9 figures and reviewer tables from reconciled CSVs, offline."""
import argparse
import csv
import html
import json
import math
import os
from collections import defaultdict
from pathlib import Path

from e9_stats import describe


POP = ("P1", "P10", "P50", "P100", "Psplit", "P100x", "P150x", "P200x")
FACTORS = (
    ("Decision updates per second", ("U0", "P50", "U1", "U10"),
     (("applied_updates_s", "Applied / s", 1), ("updates_missed", "Missed versions", 1))),
    ("Offered opens per second", ("E1000", "P50", "E50000", "E100000"),
     (("achieved_ops_s", "Successful opens (k/s)", .001), ("lost_fraction", "Dropped events (%)", 100))),
    ("Rules per policy", ("P50", "R100", "R1000"),
     (("agent_cpu_us_per_op", "Agent CPU (µs / open)", 1), ("cycle_ms_mean", "Mean cycle (ms)", 1))),
)
ALL = tuple(dict.fromkeys(POP + tuple(c for _, group, _ in FACTORS for c in group)))
CPU = (("agent_cpu_cores", "Agent CPU (cores)", 1), ("agent_mem_mib", "Agent memory (MiB)", 1))
ACTIVITY = (("active_fraction", "Active / requested (%)", 100),
            ("signed_fraction", "Signed / active (%)", 100))
POP_LABELS = ("1 on A", "10 on A", "50 on A", "100 on A", "50 A + 50 B", "100 on A", "150 on A", "200 on A")
FACTOR_LABELS = (("0", "0.1", "1", "10"), ("1,000", "10,000", "50,000", "100,000"), ("10", "100", "1,000"))


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as src:
        return list(csv.DictReader(src))


def verify(ok, reason):
    if not ok:
        raise ValueError(reason)


class Study:
    """Keep trials as the unit even when the same reference appears in several panels."""

    def __init__(self, source):
        self.trials = read_csv(source/"trials.csv")
        self.plan, self.good = defaultdict(set), defaultdict(dict)
        self.cells = {}
        slot_keys, attempts = {}, set()
        for row in self.trials:
            c, slot = row["condition"], row["slot"]
            verify(c in ALL and slot, f"unknown E9 slot {slot} ({c})")
            verify(slot_keys.setdefault(slot, c) == c, f"mixed conditions for {slot}")
            self.plan[c].add(slot)
            if row["status"] == "ok":
                key = row["attempt"]
                verify(key and key not in attempts and slot not in self.good[c], f"duplicate trial {slot}")
                attempts.add(key)
                self.good[c][slot] = row
        verify(slot_keys, "empty trial table")
        for row in read_csv(source/"stats.csv"):
            c, metric = row["condition"], row["metric"]
            check = f"inconsistent trial summary for {c} / {metric}"
            verify(c in ALL and (c, metric) not in self.cells, check)
            verify(int(row["planned"]) == len(self.plan[c]) and int(row["evaluable"]) == len(self.good[c]), check)
            used = [t for t in self.good[c].values() if t.get(metric, "")]
            ids = json.loads(row["attempts"])
            verify(len(ids) == len(used) == int(row["n"]) and set(ids) == {t["attempt"] for t in used}, check)
            values = [float(t[metric]) for t in used]
            verify(all(map(math.isfinite, values)), check)
            expected = describe(values)
            for name in ("mean", "mean_ci95_low", "mean_ci95_high"):
                if name in expected:
                    verify(math.isclose(float(row[name]), expected[name], abs_tol=1e-10), check)
                else:
                    verify(not row[name], check)
            self.cells[c, metric] = values, expected
        for c, trials in self.good.items():
            for key, _, _ in ACTIVITY + CPU + tuple(v for _,_,axis in FACTORS for v in axis):
                verify((c, key) in self.cells or all(not t.get(key) for t in trials.values()),
                       f"missing summary for {c} / {key}")

    def count(self, group):
        return f"{sum(len(self.good[c]) for c in group)}/{sum(len(self.plan[c]) for c in group)}"

    def cell(self, condition, metric, scale=1):
        values, stats = self.cells.get((condition, metric), ([], {}))
        return [v*scale for v in values], {k: v*scale for k, v in stats.items()}

    def coverage(self, condition, n):
        return f"{n}/{len(self.plan[condition])}" if self.plan[condition] else "—"


def fmt(value):
    if not value:
        return "0"
    return f"{value:.4g}" if abs(value) < 1e4 else f"{value:,.0f}"


def tick(value):
    if not value:
        return "0"
    if abs(value) < .001 or abs(value) >= 1e4:
        coefficient, exponent = f"{value:.2e}".split("e")
        return f"{float(coefficient):g}e{int(exponent)}"
    return fmt(value)


def axis(study, group, metric, scale):
    """A zero baseline and an unclipped grid, including every individual point and interval."""
    data = []
    for c in group:
        values, stats = study.cell(c, metric, scale)
        data.extend(values)
        data.extend(stats[k] for k in ("mean_ci95_low", "mean_ci95_high") if k in stats)
    if not data:
        return []
    lo = min(0, min(data))
    hi = max(100 if metric in ("active_fraction", "signed_fraction") else 0, max(data))
    if lo == hi:
        return [0]
    rough = (hi-lo) / 4
    mag = 10 ** math.floor(math.log10(rough))
    step = next(mag*d for d in (1, 2, 2.5, 5, 10) if mag*d >= rough)
    return [step*i for i in range(math.floor(lo/step), math.ceil(hi/step)+1)]


WIDTH, LEFT, COL, STEP = 1400, 192, 300, 52
INK, MUTED, GRID, BLUE = "#152d40", "#425d70", "#cbd8e0", "#006b75"


class Plot:
    def __init__(self, title, caption, height):
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" role="img">',
            '<title>'+html.escape(title)+'</title><desc>'+html.escape(caption)+'</desc>',
            '<rect width="100%" height="100%" fill="white"/>',
            '<g font-family="Arial, Helvetica, sans-serif">',
        ]
        self.text(24, 42, title, 30, weight=700)
        self.text(24, 76, caption, 20, color=MUTED)
        self.circle(33, 110)
        self.text(49, 117, "Individual trial", 19)
        self.estimate(255, 110, 226, 284)
        self.text(300, 117, "Mean and 95% confidence interval", 19)
        self.text(688, 117, "n = measured / planned", 19)
        self.text(1025, 117, "—  No observations or undefined", 19)

    def text(self, x, y, value, size=18, anchor="start", weight=400, color=INK):
        self.parts.append(f'<text x="{x:.2f}" y="{y:.2f}" font-size="{size}" fill="{color}" '
                          f'text-anchor="{anchor}" font-weight="{weight}">{html.escape(str(value))}</text>')

    def line(self, x1, y1, x2, y2, color=GRID, width=1):
        self.parts.append(f'<path d="M{x1:.2f} {y1:.2f} L{x2:.2f} {y2:.2f}" stroke="{color}" stroke-width="{width}"/>')

    def circle(self, x, y):
        self.parts.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4.3" stroke="{BLUE}" stroke-width="2.25" fill="white"/>')

    def estimate(self, x, y, lo, hi):
        if lo is not None:
            self.line(lo, y, hi, y, INK, 2.8)
            for edge in (lo, hi):
                self.line(edge, y-5.5, edge, y+5.5, INK, 2.3)
        self.parts.append(f'<path d="M{x:.2f} {y-6:.2f}l6 6 -6 6 -6 -6Z" fill="{INK}"/>')

    def banner(self, top, label, reference):
        self.parts.append(f'<rect x="18" y="{top}" width="{WIDTH-36}" height="38" fill="#e6eff2"/>')
        self.text(30, top+26, label, 21, weight=700)
        self.text(WIDTH-31, top+26, reference, 19, anchor="end")

    def panel(self, study, group, labels, fields, top, common=()):
        """One forest plot for each metric with the same row order throughout."""
        baseline = top+62
        bottom = baseline + STEP*len(group)
        for i, (c, row_label) in enumerate(zip(group, labels)):
            y = baseline + i*STEP
            if common != POP and c == "P50":
                self.parts.append(f'<rect x="21" y="{y}" width="{WIDTH-42}" height="{STEP}" fill="#f1f7f6"/>')
                row_label += "  ·  ref."
            self.text(30, y+STEP/2+7, row_label, 20, weight=700 if c == "P50" else 400)
            self.line(22, y, WIDTH-22, y)
        self.line(22, bottom, WIDTH-22, bottom)
        for j, (metric, label, mult) in enumerate(fields):
            x = LEFT+j*COL
            ticks = axis(study, common if common and metric in ("agent_cpu_cores", "agent_mem_mib") else group,
                         metric, mult)
            length = COL-86
            def transform(value):
                return x+length*(value-ticks[0])/(ticks[-1]-ticks[0]) if len(ticks)>1 else x
            self.text(x+length/2, top+21, label, 18, anchor="middle", weight=700)
            self.text(x+COL-43, top+48, "n", 17, anchor="middle", color=MUTED)
            if ticks:
                # Show fewer labels on large ranges, retaining all grid lines.
                stride = 2 if max(map(len, map(tick, ticks))) > 4 or len(ticks)>5 else 1
                for k, val in enumerate(ticks):
                    tx = transform(val)
                    self.line(tx, baseline, tx, bottom, GRID if val else "#849da9")
                    if k % stride == 0 or val == 0:
                        anchor = "start" if k == 0 and len(tick(val)) >= 5 else "middle"
                        if k == len(ticks)-1 and len(tick(val)) >= 5:
                            anchor = "end"
                        self.text(tx, top+48, tick(val), 16, anchor=anchor, color=MUTED)
            for i, c in enumerate(group):
                cy = baseline + (i+.5)*STEP
                values, stats = study.cell(c, metric, mult)
                self.text(x+COL-43, cy+6, study.coverage(c, len(values)), 17, anchor="middle", color=MUTED)
                if not values:
                    self.text(x+length/2, cy+6, "—", 20, anchor="middle", color=MUTED)
                    continue
                # Separate replicates vertically, including exact ties. Keep the
                # mean and interval on a distinct track below the raw points.
                for idx, value in enumerate(values):
                    self.circle(transform(value), cy-17+20*idx/max(1,len(values)-1))
                lo, hi = (transform(stats[q]) if q in stats else None
                          for q in ("mean_ci95_low", "mean_ci95_high"))
                self.estimate(transform(stats["mean"]), cy+15, lo, hi)
        return bottom

    def svg(self):
        return "\n".join(self.parts+["</g>", "</svg>", ""])


def population(study):
    plot = Plot("Pod activity, report coverage and agent cost",
                "R1.4 E9  ·  R2.7  ·  R2.12  |  " + study.count(POP) +
                " evaluable trials. Each row gives the requested Pods on workers A and B.", 884)
    plot.banner(139, "110 Pod slots per worker", "One worker or two at the same total offered rate")
    first = plot.panel(study, POP[:5], POP_LABELS[:5], ACTIVITY+CPU, 186, POP)
    plot.banner(first+15, "250 Pod slots on worker A", "Same workload rate and placement across these three levels")
    end = plot.panel(study, POP[5:], POP_LABELS[5:], ACTIVITY+CPU, first+62, POP)
    plot.text(25, end+36, "Active Pods sustained successful operations every second. Signed coverage uses only active Pods as the denominator.", 19)
    plot.text(25, end+66, "The split placement adds a second worker. CPU and memory sum both agents. Each row uses fresh deployments.", 19)
    return plot.svg()


def factors(study):
    common = tuple(dict.fromkeys(c for _, group, _ in FACTORS for c in group))
    plot = Plot("RuntimeGuard across update rates, workloads and policy sizes",
                "R1.4 E9  |  " + study.count(common) +
                " evaluable trials. Each reference row reuses the same P50 trials at 50 Pods on worker A.", 1160)
    top = 139
    descriptions = ("Applied during the window · missed by collection close",
                    "Node-wide loss uses generated events as its denominator",
                    "Equal numbers of file and executable rules")
    for i, (label, group, axes) in enumerate(FACTORS):
        plot.banner(top, label, descriptions[i])
        end = plot.panel(study, group, FACTOR_LABELS[i], axes+CPU, top+44, common)
        top = end+12
    plot.text(25, end+39, "Reference settings are 0.1 updates/s, 10,000 offered opens/s and 10 rules per policy. Only one factor changes at a time.", 19)
    plot.text(25, end+69, "Agent CPU and memory share scales across groups. Each estimate weights trials equally. See the tables for exact counts.", 19)
    return plot.svg()


def md_table(headers, rows):
    def line(cells):
        return "| " + " | ".join(str(cell).replace("|", "&#124;").replace("\n", " ") for cell in cells) + " |"
    return "\n".join([line(headers), line(["---"]+["---:"]*(len(headers)-1))] + [line(r) for r in rows])


def estimate(study, c, key, scale):
    values, stats = study.cell(c, key, scale)
    n = study.coverage(c, len(values))
    if not values:
        return f"— ({n})" if n != "—" else "—"
    center = fmt(stats["mean"])
    if len(values) > 1:
        center += f" [{fmt(stats['mean_ci95_low'])}, {fmt(stats['mean_ci95_high'])}]"
    return f"{center} ({n})"


def table_text(study, source, out):
    def link(name):
        return os.path.relpath(source/name, out).replace(os.sep, "/").replace(" ", "%20")
    sections = [
        "# E9 scaling results",
        f"**{study.count(ALL)} evaluable trial slots** in the supplied roster. "
        "P50 is shared by the population study and the three single-factor comparisons. "
        "P100 is common to the placement and Pod limit questions. Each physical trial counts once.",
        "Each estimate gives the trial mean, its descriptive 95% Student interval in brackets and "
        "the number measured over the number planned in parentheses. A single measurement has no interval. "
        "A dash indicates missing or undefined data. Intervals can extend outside the physical range. "
        "Few trials give imprecise intervals. The unit is a fresh deployment.",
        f"[Trial records]({link('trials.csv')}) include technical exclusions. "
        f"[Condition estimates]({link('stats.csv')}) identify the contributing attempt IDs for each estimate.",
        "## R1.4 E9, R2.7 and R2.12 · Population and placement",
        "![Active Pods, signed report coverage and agent resources](population.svg)",
        "Worker A carries the single-worker conditions. Psplit assigns 50 Pods to each worker. "
        "This also doubles the available worker CPU. Conditions ending in x use 250 Pod slots per worker. "
        "The others use 110. Compare P100 and P100x for the limit change, then P100x, P150x and P200x "
        "for sustained population at the higher limit.",
    ]

    def table(group, columns):
        return md_table(["Condition"] + [label for _,label,_ in columns],
                        [[c]+[estimate(study, c, key, scale) for key,_,scale in columns] for c in group])

    sections += [
        table(POP, (("active_pods", "Active Pods", 1), ("signed_pods", "Signed active Pods", 1)) + ACTIVITY),
        "An active UID meets the placement, identity, readiness and initial policy checks and completed a successful "
        "open in every measured second. Signed coverage requires a verified signature bound to the policy and UID. "
        "It is undefined with zero active Pods. Full verifier validity and compliance are reported separately.",
        table(POP, (("valid_pods", "With a valid report", 1), ("compliant_pods", "Authorized and compliant", 1),
                    ("achieved_ops_s", "Successful opens/s", 1))),
        "## R1.4 E9 · Single-factor comparisons",
        "![Policy updates, offered opens and rule counts](factors.svg)",
        "At the shared P50 reference, 50 Pods receive 0.1 decision updates/s and 10,000 offered opens/s "
        "in total with 10 rules per policy. The CPU and memory scales are shared across the three groups.",
    ]
    for i, (label, group, axes) in enumerate(FACTORS):
        desc = (
            "The applied rate uses updates submitted and confirmed in the measurement window. "
            "A missed version was accepted but had no observed application by collection close.",
            "Successful opens count workload operations. Node-wide event loss uses BPF drops over generated events. "
            "The two populations differ.",
            "CPU cost is the measured agent CPU time per successful open. The policy has equal numbers "
            "of file and executable rules.",
        )[i]
        sections += ["### "+label, desc, table(group, axes+CPU)]
    sections += [
        "## Resources and throughput by configuration",
        "Worker CPU includes the agent. Adding the two would double count agent work. The split configuration "
        "sums agent and worker use across the two workers. Memory is the mean of one sample per second.",
        table(ALL, CPU + (("node_cpu_cores", "Worker CPU (cores)", 1), ("node_mem_mib", "Worker memory (MiB)", 1))),
        table(ALL, (("offered_ops_s", "Offered opens/s", 1), ("attempted_ops_s", "Attempted opens/s", 1),
                    ("achieved_ops_s", "Successful opens/s", 1), ("agent_cpu_us_per_op", "Agent µs/open", 1))),
        table(ALL, (("cycle_ms_mean", "Cycle (ms)", 1), ("api_calls_per_cycle", "API calls/cycle", 1),
                    ("generated", "Generated events", 1), ("dropped", "Dropped events", 1))),
        "## Pilot observations",
        "The pilot measures from decision request to receipt of the matching active policy or first signed report. "
        "Publication includes the reporting cadence and delivery. A remote effect can occur earlier than receipt. "
        "These estimates average trial means. Per-event causal bounds are retained in each trial’s events.csv.",
        table(ALL, (("initial_activation_receipt_ms_mean", "Initial activation (ms)", 1),
                    ("initial_publication_receipt_ms_mean", "Initial publication (s)", .001),
                    ("update_activation_receipt_ms_mean", "Update activation (ms)", 1),
                    ("update_publication_receipt_ms_mean", "Update publication (s)", .001))),
        "## Individual deployments",
        "Rows retain the recorded attempt identifiers. A dash in the attempt column denotes an unattempted slot. "
        "Excluded attempts stay in the source records and contribute no estimates.",
    ]
    cols = ("active_pods", "signed_pods", "achieved_ops_s", "agent_cpu_cores", "agent_mem_mib")
    records = []
    for row in study.trials:
        values = [fmt(float(row[k])) if row["status"] == "ok" and row.get(k) else "—" for k in cols]
        records.append([row["slot"], row["attempt"] or "—", row["status"], row["pods"]] + values)
    sections.append(md_table(["Slot", "Attempt", "Status", "Requested", "Active", "Signed",
                              "Opens/s", "Agent cores", "Agent MiB"], records))
    return "\n\n".join(sections)+"\n"


def render(source, out):
    study = Study(source)
    files = {"population.svg": population(study), "factors.svg": factors(study),
             "tables.md": table_text(study, source, out)}
    out.mkdir(parents=True, exist_ok=False)
    for name, content in files.items():
        with (out/name).open("x", encoding="utf-8", newline="\n") as f:
            f.write(content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="directory with trials.csv and stats.csv")
    parser.add_argument("out", type=Path, help="new directory for SVG and Markdown")
    args = parser.parse_args()
    render(args.source, args.out)
