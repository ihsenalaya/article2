"""Generate the R2.12 publication figure from reconciled LEGACY tables."""
import csv
from html import escape
import json
import math
from pathlib import Path
from statistics import mean, stdev
import sys

INK = "#162d42"
MUTED = "#41586a"
LINE = "#cfdae1"
BLUE = "#23629b"
GREEN = "#00766d"
TRACK = "#e2e9ed"
WIDTH = 1440
HEIGHT = 1280
LEFT, RIGHT = 50, WIDTH - 50
LEVELS = (1, 10, 50, 100)
T975 = (None, None, 12.706204736, 4.302652730, 3.182446305, 2.776445105)
COLUMNS = ("Running 40 s", "Valid in trial", "Valid in hold", "Both, hold", "Positive in hold")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        yield from csv.DictReader(f)


def bounds(group, trial):
    """Count each UID once and retain the possible joint upper count."""
    def count(predicate):
        return sum(1 for r in group if predicate(r))

    for r in group:
        check(r["uid"] and r["running_40s"] in ("yes", "no", "indeterminate")
              and r["verified_40s"] in ("yes", "no", "indeterminate")
              and r["verified_trial"] in ("True", "False")
              and (r["verified_40s"] == "no" or r["verified_trial"] == "True"), "invalid UID state")
    inside = count(lambda r: r["verified_trial"] == "True")
    intervals = (
        (count(lambda r: r["running_40s"] == "yes"), count(lambda r: r["running_40s"] != "no")),
        (inside, inside),
        (count(lambda r: r["running_40s"] == "yes" and r["verified_trial"] == "True"),
         count(lambda r: r["running_40s"] != "no" and r["verified_trial"] == "True")),
        (count(lambda r: r["verified_40s"] == "yes"), count(lambda r: r["verified_40s"] != "no")),
        (count(lambda r: r["verified_40s"] == r["running_40s"] == "yes"),
         count(lambda r: "no" not in (r["running_40s"], r["verified_40s"]))),
    )
    keys = (("running_40s", "running_upper"), ("verified_trial", "verified_trial"),
            ("running_and_verified_trial", None), ("verified_40s", "verified_upper"),
            ("joint_40s", "joint_upper"))
    for pair, fields in zip(intervals, keys):
        for n, field in zip(pair, fields):
            if field:
                check(n == int(trial[field]), "inconsistent coverage " + field)
    for r in group:
        check(r["positive_40s"] in ("True", "False")
              and (r["positive_40s"] == "False" or r["verified_40s"] == "yes"),
              "positive report requires definite valid coverage")
    positive = count(lambda r: r["positive_40s"] == "True")
    check(positive == int(trial["positive_40s"]), "inconsistent coverage positive_40s")
    return intervals[:2] + intervals[3:] + ((positive, positive),)


def load_study(folder):
    expected = {(series, n, rep) for series, levels in (("E1", LEVELS), ("E4", (100,)))
                for n in levels for rep in range(1, 6)}
    trials, groups, slots = {}, {}, set()
    for r in rows(folder/"deployments.csv"):
        key = r["series"], int(r["requested"]), int(r["repetition"])
        check(key in expected and key not in trials and r["attempt"] not in groups
              and r["slot"] not in slots, "unexpected or repeated deployment")
        slots.add(r["slot"])
        trials[key], groups[r["attempt"]] = r, []
    check(trials.keys() == expected, "missing deployment")
    seen = set()
    for r in rows(folder/"uids.csv"):
        uid = r["uid"]
        check(r["attempt"] in groups and (not uid or uid not in seen), "UID history")
        seen.add(uid)
        groups[r["attempt"]].append(r)
    estimates = {}
    for r in rows(folder/"estimates.csv"):
        if r["series"] == "E1" and r["metric"] == "activation_mean_ms":
            n = int(r["requested"])
            check(n in LEVELS and n not in estimates, "duplicate condition")
            estimates[n] = r
    check(estimates.keys() == set(LEVELS), "missing E1 estimate")
    early, late = {}, []
    for (series, n, rep), d in sorted(trials.items()):
        group = groups[d["attempt"]]
        check(len(group) == n == len({r["name"] for r in group})
              and all(r["slot"] == d["slot"] and r["series"] == series for r in group), "UID denominator")
        if series == "E4":
            check(int(d["window_end_ns"])-int(d["window_start_ns"]) == 40_000_000_000, "hold duration")
            late.append(bounds(group, d))
            continue
        delays = [float(r["active_ms"]) for r in group if r["active_ms"]]
        observed = float(d["activation_mean_ms"]) if d["activation_mean_ms"] else None
        check(len(delays) == int(d["active"]) and all(0 <= t < math.inf for t in delays)
              and ((observed is None and not delays) or
                   (bool(delays) and observed is not None and math.isclose(mean(delays), observed))),
              "activation denominator or mean")
        early.setdefault(n, []).append((observed, len(delays), d["attempt"]))
    for n, observations in early.items():
        cell = estimates[n]
        ys = [t for t, _, _ in observations if t is not None]
        valid_ids = [a for t, _, a in observations if t is not None]
        check(int(cell["n"]) == len(ys) and json.loads(cell["attempts"]) == valid_ids
              and int(cell["deployments"]) == 5, "activation estimate cohort")
        mid = mean(ys) if ys else None
        half = T975[len(ys)] * stdev(ys) / math.sqrt(len(ys)) if len(ys) > 1 else None
        interval = (mid-half, mid+half) if half else (None, None)
        for k, expected_value in zip(("mean", "mean_ci95_low", "mean_ci95_high"), (mid, *interval)):
            raw = cell.get(k, "")
            check((not raw and expected_value is None) or
                  (bool(raw) and expected_value is not None and
                   math.isclose(float(raw), expected_value, abs_tol=1e-8)), "activation estimate " + k)
        early[n] = observations, mid, interval
    return early, late


def scale(early):
    data = [0.0]
    for values, _, ci in early.values():
        data.extend(t for t, _, _ in values if t is not None)
        data.extend(t for t in ci if t is not None)
    unit, divisor = ("s", 1000) if max(data) >= 1000 else ("ms", 1)
    lo, hi = min(data)/divisor, max(data)/divisor
    rough = (hi-lo)/5 if hi > lo else 0.2
    power = 10 ** math.floor(math.log10(rough))
    step = next(m*power for m in (1, 2, 2.5, 5, 10) if m*power >= rough)
    ticks = [i*step for i in range(math.floor(lo/step), math.ceil(hi/step)+1)]
    if len(ticks) == 1:
        ticks.append(step)
    return unit, divisor, ticks


class SVG:
    def __init__(self):
        self.items = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
            f'viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title summary">',
            '<title id="title">Policy activation and simultaneous Pod execution in LEGACY</title>',
            '<desc id="summary">E1 compares five deployments at each of four populations. '
            'E4 counts continuously running containers and distinct Pod UIDs with a valid signed report '
            'across five separate 40-second intervals. Every data mark includes its numerical value.</desc>',
            '<defs><pattern id="uncertain" width="6" height="6" patternUnits="userSpaceOnUse">'
            '<rect width="6" height="6" fill="#ffdfa1"/>'
            '<path d="M-1 1L1 -1M0 6L6 0M5 7L7 5" stroke="#92510c" stroke-width="2"/></pattern></defs>',
            '<rect width="100%" height="100%" fill="white"/>',
            '<g font-family="Arial, Helvetica, sans-serif" style="font-variant-numeric:tabular-nums">'
        ]

    def text(self, x, y, msg, size=20, color=INK, bold=False, anchor="start"):
        weight = 700 if bold else 400
        self.items.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
                          f'font-weight="{weight}" fill="{color}">{escape(str(msg))}</text>')

    def line(self, x1, y1, x2, y2, stroke=LINE, width=1.5):
        self.items.append(f'<line x1="{x1:.3f}" y1="{y1}" x2="{x2:.3f}" y2="{y2}" '
                          f'stroke="{stroke}" stroke-width="{width}"/>')

    def rect(self, x, y, width, height, color):
        if width > 0:
            self.items.append(f'<rect x="{x:.3f}" y="{y}" width="{width:.3f}" height="{height}" fill="{color}"/>')

    def dot(self, x, y):
        self.items.append(f'<circle cx="{x:.3f}" cy="{y}" r="4.3" fill="{BLUE}"/>')

    def diamond(self, x, y):
        self.items.append(f'<path d="M{x:.3f} {y-6}l7 6 -7 6 -7 -6Z" fill="{INK}"/>')

    def data(self, name):
        self.items.append(f'<g><title>{escape(name)}</title>')

    def end(self):
        self.items.append('</g>')

    def finish(self):
        return "\n".join([*self.items, "</g>", "</svg>", ""])


def draw_activation(svg, early):
    unit, divisor, ticks = scale(early)
    start, stop = 724, 1368

    def x(v):
        return start + (v - ticks[0]) / (ticks[-1] - ticks[0]) * (stop - start)

    svg.text(LEFT, 150, "A", 29, BLUE, True)
    svg.text(94, 150, "E1   Policy activation by requested population", 29, bold=True)
    svg.text(LEFT, 184, "Each cell gives the mean delay among detected activations and the number activated / requested.",
             20, MUTED)
    svg.text(86, 236, "Pods", 19, MUTED, True, "middle")
    for i in range(5):
        svg.text(195+i*103, 236, f"Run {i+1}", 19, MUTED, True, "middle")
    svg.text(start, 236, f"Delay from Pod request to activation receipt ({unit})", 20, INK, True)
    svg.line(LEFT, 252, RIGHT, 252)
    for tick in ticks:
        pos = x(tick)
        svg.line(pos, 253, pos, 628, "#a5b7c5" if tick == 0 else "#e1e8ed")
        svg.text(round(pos, 2), 655, f"{tick:.4g}", 18, MUTED, anchor="middle")
    svg.line(670, 214, 670, 628)
    for i, n in enumerate(LEVELS):
        raw, avg, (lo, hi) = early[n]
        centre = 295 + 94*i
        svg.text(86, centre+12, n, 25, INK, True, "middle")
        for j, (t, count, _) in enumerate(raw):
            delay = f"{t/divisor:.4g}" if t is not None else "—"
            tx = 195+j*103
            svg.data(f"E1, {n} requested, run {j+1}, {count}/{n} active, mean {delay} {unit}")
            svg.text(tx, centre-1, delay, 21, BLUE, True, "middle")
            svg.text(tx, centre+25, f"{count}/{n}", 17, MUTED, anchor="middle")
            if t is not None:
                svg.dot(x(t/divisor), centre-24+j*10)
            svg.end()
        if avg is not None:
            dy = centre+31
            label = f"{n} Pods, mean {avg/divisor:.5g} {unit}"
            if lo is not None:
                label += f", nominal 95% CI [{lo/divisor:.5g}, {hi/divisor:.5g}]"
            svg.data(label)
            if lo is not None:
                a, b = x(lo/divisor), x(hi/divisor)
                svg.line(a, dy, b, dy, INK, 2.5)
                for pos in (a, b):
                    svg.line(pos, dy-5, pos, dy+5, INK, 2)
            svg.diamond(x(avg/divisor), dy)
            svg.end()
        svg.line(LEFT, 346+i*94, RIGHT, 346+i*94)
    svg.dot(58, 682)
    svg.text(76, 688, "Run means, top to bottom", 18, MUTED)
    svg.line(348, 682, 391, 682, INK, 2)
    svg.diamond(370, 682)
    svg.text(407, 688, "Mean of runs and descriptive 95% Student interval when defined", 18, MUTED)
    svg.text(RIGHT, 688, "—   No activation detected", 18, MUTED, anchor="end")


def draw_hold(svg, late):
    svg.text(LEFT, 752, "B", 29, GREEN, True)
    svg.text(94, 752, "E4   Concurrent execution and valid signed reports", 29, bold=True)
    svg.text(LEFT, 787, "Each run requested 100 Pods. “Both” requires continuous execution and a valid report for that UID in the same 40 s.",
             20, MUTED)
    svg.text(87, 837, "Run", 19, MUTED, True, "middle")
    centres = [265+249*j for j in range(len(COLUMNS))]
    for cx, label in zip(centres, COLUMNS):
        svg.text(cx, 837, label, 20, INK, True, "middle")
    svg.line(LEFT, 852, RIGHT, 852)
    for i, intervals in enumerate(late, 1):
        cy = 883 + (i-1)*58
        svg.text(87, cy+5, i, 22, INK, True, "middle")
        for label, cx, (low, high) in zip(COLUMNS, centres, intervals):
            value = f"{low}/100" if low == high else f"{low}–{high}/100"
            svg.data(f"E4, run {i}, {label}, {value} UIDs")
            svg.text(cx, cy-3, value, 20, INK, True, "middle")
            svg.rect(cx-100, cy+7, 200, 9, TRACK)
            svg.rect(cx-100, cy+7, 2*low, 9, GREEN)
            svg.rect(cx-100+2*low, cy+7, 2*(high-low), 9, "url(#uncertain)")
            svg.end()
        svg.line(LEFT, cy+27, RIGHT, cy+27)
    for x, color, label in ((50, GREEN, "Confirmed"), (247, "url(#uncertain)", "Boundary uncertainty"),
                            (535, TRACK, "Outside criterion")):
        svg.rect(x, 1167, 33, 12, color)
        svg.text(x+45, 1180, label, 18, MUTED)
    svg.text(RIGHT, 1180, "Ranges give lower and upper UID counts.", 18, MUTED, anchor="end")
    svg.text(LEFT, 1220, "Hold coverage requires signing within the fixed 40 s. A positive report must also be authorized and compliant.",
             19, INK)
    svg.text(LEFT, 1253, "User space used two SMT siblings on an eight-vCPU worker. These results do not establish native two-vCPU capacity.",
             19, MUTED)


def write_figure(output):
    """Write a new, self-contained summary.svg alongside the authoritative CSVs."""
    output = Path(output)
    early, late = load_study(output)
    svg = SVG()
    svg.text(LEFT, 52, "Policy activation and simultaneous Pod execution", 36, INK, True)
    svg.text(RIGHT, 49, "R2.12   /   LEGACY", 19, BLUE, True, "end")
    svg.text(LEFT, 89, "One worker   ·   110 Pod slots   ·   Audit mode   ·   sleep 3600   ·   Five independent deployments per condition",
             20, MUTED)
    svg.line(LEFT, 107, RIGHT, 107, INK, 2)
    draw_activation(svg, early)
    draw_hold(svg, late)
    path = output/"summary.svg"
    with path.open("x", encoding="utf-8", newline="") as stream:
        stream.write(svg.finish())
    return path


if __name__ == "__main__":
    write_figure(Path(sys.argv[1]))
