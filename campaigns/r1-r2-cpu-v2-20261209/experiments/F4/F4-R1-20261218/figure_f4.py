"""Reconcile both F4 metrics tables and draw an offline, deterministic SVG."""
import argparse
import csv
from html import escape
from math import ceil, floor, isclose, isfinite, log10, sqrt
from pathlib import Path
from statistics import mean, stdev

from f4_plan import CONCURRENCY, roster

CPU = "cpu_us_per_attempt"
RATE = "completed_per_second"
PAIRS = (("8 minus 2", "OFF"), ("8 minus 2", "ON"),
         ("ON minus OFF", 2), ("ON minus OFF", 8))
BLOCKS = (1, 2, 3)
WIDTH, HEIGHT = 1600, 1440
LEFT, RIGHT = 50, WIDTH - 50
INK, MUTED, GRID = "#162d42", "#41586a", "#cddbe3"
BLUE, TEAL = "#205e9c", "#007267"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        keys = reader.fieldnames
        check(keys and len(keys) == len(set(keys)), "invalid headers in " + path.name)
        for row in reader:
            check(None not in row and None not in row.values(), "broken row in " + path.name)
            yield row


def agree(row, field, expected):
    value = float(row[field])
    check(isfinite(value) and isclose(value, expected, rel_tol=1e-12, abs_tol=0),
          "inconsistent " + field)


def load_trials(folder):
    cells = {}
    seen = {key: set() for key in ("attempt", "uid", "stdout_sha256")}
    plan = {d["slot"]: d for d in roster()}
    for row in read(folder/"trials.csv"):
        slot = row["slot"]
        check(slot in plan, "duplicate or unknown slot")
        d = plan.pop(slot)
        for key in ("concurrency", "block", "observation", "user_cpus", "op", "attempts"):
            check(row[key] == str(d[key]), "wrong " + key)
        check(int(row["n_per_worker"]) == d["attempts_per_worker"], "worker count")
        for key, ids in seen.items():
            check(row[key].strip() and row[key] not in ids, "missing or repeated " + key)
            ids.add(row[key])
        a = d["attempts"]
        n, errors = int(row["completed"]), int(row["errors"])
        check(n >= 0 and errors >= 0 and n + errors == a, "outcome counts")
        user, system, wall = (float(row[k]) for k in ("cpu_user_seconds", "cpu_sys_seconds", "wall_seconds"))
        check(all(isfinite(v) and v >= 0 for v in (user, system, wall)) and wall > 0, "time values")
        cost = (user + system) * 1e6 / a
        rate = n / wall
        agree(row, "cpu_total_seconds", user + system)
        agree(row, CPU, cost)
        agree(row, "attempts_per_second", a / wall)
        agree(row, RATE, rate)
        key = (d["user_cpus"], d["observation"], d["concurrency"])
        cells.setdefault(key, {})[d["block"]] = {
            "slot": slot, "attempts": a, "completed": n, "errors": errors, CPU: cost, RATE: rate}
    check(not plan and len(cells) == 16 and all(set(c) == set(BLOCKS) for c in cells.values()),
          "incomplete trial grid")
    return cells


def load_pairs(folder, cells):
    """Recompute all 80 contrasts from the individual block values."""
    data = {}
    for row in read(folder/"paired.csv"):
        axis = row["contrast"]
        k = int(row["concurrency"])
        metric = row["metric"]
        if axis == "8 minus 2":
            fixed = row["fixed_observation"]
            check(row["fixed_user_cpus"] == "", "CPU contrast")
            a, b = (2, fixed, k), (8, fixed, k)
        else:
            fixed = int(row["fixed_user_cpus"])
            check(row["fixed_observation"] == "", "tracking contrast")
            a, b = (fixed, "OFF", k), (fixed, "ON", k)
        key = axis, fixed, k, metric
        check((axis, fixed) in PAIRS and k in CONCURRENCY and key not in data and
              metric in (CPU, RATE, "attempts", "completed", "errors") and int(row["n_blocks"]) == 3,
              "unknown or repeated contrast")
        x, y = ([cells[label][block][metric] for block in BLOCKS] for label in (a, b))
        delta = [v-u for u, v in zip(x, y)]
        mu = mean(delta)
        half = 4.30265273 * stdev(delta) / sqrt(3)
        agree(row, "baseline_mean", mean(x))
        agree(row, "comparison_mean", mean(y))
        for i, d in enumerate(delta, 1):
            agree(row, "delta_block"+str(i), d)
        bounds = mu, mu-half, mu+half
        for name, value in zip(("mean_delta", "low95", "high95"), bounds):
            agree(row, name, value)
        data[key] = bounds
    check(len(data) == 80, "incomplete paired grid")
    return data


def scale(values):
    """Common linear dot-plot scale within one endpoint, padded on both sides."""
    low, high = min(values), max(values)
    if high == 0:
        return [0, 0.25, 0.5, 0.75, 1]
    middle = low + (high-low)/2
    half = max(0.55*(high-low), 0.05*high)
    left = max(0, middle-half)
    right = middle+half
    rough = (right-left)/4.5
    decade = 10 ** floor(log10(rough))
    step = next(m*decade for m in (1, 2, 2.5, 5, 10) if m*decade >= rough)
    return [i*step for i in range(floor(left/step), ceil(right/step)+1)]


def short(x, precision=3, signed=False):
    if x == 0:
        return "0"
    digits = precision - 1 - floor(log10(abs(x)))
    if digits > 4 or digits < -3:
        s = f"{x:.1e}"
    else:
        s = f"{round(x, digits):.{max(0,digits)}f}"
    return (("+" if signed and x > 0 else "") + s).replace("-", "−")


def workers(k):
    return f"{k} worker" + ("s" if k > 1 else "")


class SVG:
    def __init__(self):
        self.content = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
            f'viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title description">',
            '<title id="title">F4. CPU time per attempted execution and achieved throughput</title>',
            '<desc id="description">Three trials per condition on one eight-vCPU VM. '
            'Each row shows three block values and their mean. The lower table gives '
            'differences by CPU affinity and tracking, matched by block.</desc>',
            '<rect fill="white" width="100%" height="100%"/>',
            '<g font-family="Arial, Helvetica, sans-serif" style="font-variant-numeric:tabular-nums">'
        ]

    def text(self, x, y, msg, size=20, color=INK, bold=False, anchor="start"):
        self.content.append(f'<text x="{x:.2f}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
                            f'font-weight="{700 if bold else 400}" fill="{color}">{escape(str(msg))}</text>')

    def line(self, x1, y1, x2, y2, color=GRID, width=1.5):
        self.content.append(f'<line x1="{x1:.2f}" y1="{y1}" x2="{x2:.2f}" y2="{y2}" '
                            f'stroke="{color}" stroke-width="{width}"/>')

    def dot(self, x, y, color, filled, title):
        fill = color if filled else "white"
        self.content.append(f'<circle cx="{x:.2f}" cy="{y}" r="4.3" stroke="{color}" '
                            f'stroke-width="2" fill="{fill}"><title>{escape(title)}</title></circle>')

    def data(self, title):
        self.content.append("<g><title>" + escape(title) + "</title>")

    def end(self):
        self.content.append("</g>")


def plot(svg, cells):
    top, step = 194, 40
    bottom = top + 16*step
    for index in range(0, 16, 2):
        y = top + index*step
        if index % 4 == 0:
            svg.line(LEFT, y, RIGHT, y, "#a9bfcc", 1.8)
            svg.text(98, y+89, CONCURRENCY[index//4], 27, INK, True, "middle")
        else:
            svg.line(164, y, RIGHT, y)
        svg.text(205, y+48, 2 if index % 4 == 0 else 8, 24, INK, True, "middle")
    svg.line(LEFT, bottom, RIGHT, bottom, "#a9bfcc", 1.8)
    for x, name in [(98, "Workers"), (205, "CPUs"), (304, "Tracking")]:
        svg.text(x, 175, name, 20, MUTED, True, "middle")
    for i in range(16):
        svg.text(304, top+i*step+27, "ON" if i%2 else "OFF", 19, INK, bool(i%2), "middle")
    for field, a, end, label, title, color in [
            (CPU, 385, 815, 935, "A · CPU time (µs per attempt)", BLUE),
            (RATE, 1000, 1430, RIGHT, "B · Throughput (completions/s)", TEAL)]:
        svg.text(a, 135, title, 26, color, True)
        svg.text(label, 175, "Mean", 20, MUTED, True, "end")
        ticks = scale([r[field] for cell in cells.values() for r in cell.values()])

        def x(t):
            return a + (t-ticks[0]) * (end-a) / (ticks[-1]-ticks[0])

        for tick in ticks:
            svg.line(x(tick), top, x(tick), bottom, "#dfe7ed", 1.3)
            svg.text(x(tick), 175, f"{tick:.6g}", 18, MUTED, anchor="middle")
        for i in range(16):
            k, cpus, mode = CONCURRENCY[i//4], (2, 8)[i//2 % 2], ("OFF", "ON")[i%2]
            trials = cells[cpus, mode, k]
            avg = mean(trials[b][field] for b in BLOCKS)
            cy = top + i*step+step//2
            svg.data(f"{cpus} CPUs, {mode}, {workers(k)}, mean {field} = {avg}")
            svg.line(x(avg), cy-17, x(avg), cy+17, INK, 2.5)
            for y in (cy-17, cy+17):
                svg.line(x(avg)-4, y, x(avg)+4, y, INK, 2)
            for block in BLOCKS:
                row = trials[block]
                svg.dot(x(row[field]), cy+(block-2)*10.75, color, mode == "ON",
                        f"{row['slot']}, block {block}, {field} = {row[field]}")
            svg.text(label, cy+7, short(avg, 4), 21, color, True, "end")
            svg.end()
    svg.text(LEFT, 871, "Each row shows blocks 1, 2 and 3 from top to bottom. A vertical line marks the arithmetic mean.",
             21, MUTED)
    svg.dot(1234, 864, INK, False, "Untracked Pod")
    svg.text(1250, 871, "OFF", 20, MUTED)
    svg.dot(1364, 864, INK, True, "Tracked Pod")
    svg.text(1380, 871, "ON", 20, MUTED)


def paired(svg, pairs):
    svg.line(LEFT, 904, RIGHT, 904, INK, 2)
    svg.text(LEFT, 946, "Paired differences", 29, INK, True)
    svg.text(LEFT, 980, "Each cell gives the mean of three within-block differences and a descriptive 95% Student interval (df = 2).",
             21, MUTED)
    svg.text(LEFT, 1055, "Difference", 20, MUTED, True)
    svg.text(240, 1055, "Fixed", 20, MUTED, True, "middle")
    for i, (axis, fixed) in enumerate(PAIRS):
        y = 1070+60*i
        if i%2 == 0:
            svg.text(LEFT, y+67, "8 − 2 CPUs" if i == 0 else "ON − OFF", 22, INK, True)
        svg.text(240, y+37, f"{fixed} CPUs" if i > 1 else fixed, 21, INK, True, "middle")
        svg.line(LEFT if i%2 == 0 else 176, y, RIGHT, y)
    svg.line(LEFT, 1310, RIGHT, 1310)
    svg.line(930, 997, 930, 1310)
    for field, offset, title, color in [
            (CPU, 310, "C · CPU time (µs per attempt)", BLUE),
            (RATE, 930, "D · Throughput (completions/s)", TEAL)]:
        svg.text(offset+310, 1019, title, 24, color, True, "middle")
        for j, k in enumerate(CONCURRENCY):
            x = offset+77.5+155*j
            svg.text(x, 1055, workers(k), 19, MUTED, True, "middle")
            for i, (axis, fixed) in enumerate(PAIRS):
                mu, lo, hi = pairs[axis, fixed, k, field]
                cy = 1070+60*i
                svg.data(f"{axis}, fixed {fixed}, {workers(k)}, {field}, mean {mu}, 95% interval [{lo}, {hi}]")
                svg.text(x, cy+24, short(mu, signed=True), 21, color, True, "middle")
                bounds = f"[{short(lo)}, {short(hi)}]"
                svg.text(x, cy+48, bounds, 18 if len(bounds) < 17 else 15, MUTED, anchor="middle")
                svg.end()


def write_figure(metrics_dir, output_dir):
    """Write a new summary.svg from the two CSVs created by f4_compare.replay."""
    folder = Path(metrics_dir)
    cells = load_trials(folder)
    pairs = load_pairs(folder, cells)
    runs = [r for cell in cells.values() for r in cell.values()]
    totals = [sum(r[k] for r in runs) for k in ("attempts", "completed", "errors")]
    svg = SVG()
    svg.text(LEFT, 51, "CPU cost and throughput by generator concurrency", 36, INK, True)
    svg.text(RIGHT, 48, "R2.7   /   F4", 21, BLUE, True, "end")
    svg.text(LEFT, 87, f"One eight-vCPU VM   ·   {len(runs)} trials   ·   {totals[0]:,} attempts   ·   "
             f"{totals[1]:,} completions   ·   {totals[2]:,} errors", 22, MUTED)
    plot(svg, cells)
    paired(svg, pairs)
    svg.text(LEFT, 1347, "CPUs denote user-space affinity on one host. CPUs 0 and 1 are SMT siblings. All eight logical CPUs stayed online.",
             21, INK)
    svg.text(LEFT, 1381, "ON tracks the Pod in audit mode. OFF leaves it untracked with the agent running. Each worker attempted 1,500 launches of /bin/true.",
             21, MUTED)
    svg.text(LEFT, 1415, "CPU time covers the generator and its reaped children in one interval per trial. Throughput counts completed launches per elapsed second.",
             21, MUTED)
    svg.end()
    svg.content.append("</svg>")
    path = Path(output_dir)/"summary.svg"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as stream:
        stream.write("\n".join(svg.content)+"\n")
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metrics_dir", type=Path)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    write_figure(args.metrics_dir, args.output_dir)
