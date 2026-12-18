#!/usr/bin/env python3
"""Exploratory E9 linearity checks on fully reconciled, trial-level data."""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
from statistics import mean

from e9_stats import T975, check, describe, write_rows
from roster import roster


COMMON = ("agent_cpu_cores", "cycle_ms_mean", "api_calls_per_cycle")
# The x coordinates are offered quantities. Generated/emitted are node observations.
SERIES = (
    ("population_110", "pods", ("P1", "P10", "P50", "P100"), COMMON),
    ("population_250", "pods", ("P100x", "P150x", "P200x"), COMMON),
    ("updates", "updates", ("U0", "P50", "U1", "U10"), COMMON + ("applied_updates_s",)),
    ("events", "rate", ("E1000", "P50", "E50000", "E100000"),
     COMMON + ("achieved_ops_s", "generated_s", "emitted_s")),
    ("rules", "rules", ("P50", "R100", "R1000"), COMMON),
)
KEY = ["series", "x_field", "metric", "placement", "maxpods", "levels", "trials"]
DIAGNOSTICS = KEY + [
    "min_x", "max_x", "df_lack", "df_pure", "ss_lack", "ss_pure", "ss_total", "f_lack",
    "f_critical_95", "lack_status", "max_mean_error", "level_mean_range", "error_over_range",
    "max_level_leverage", "r_squared", "decision",
]
COEFFICIENTS = KEY + [
    "min_x", "max_x", "intercept", "intercept_low95", "intercept_high95",
    "slope", "slope_low95", "slope_high95", "r_squared", "residual_df", "interval_status",
    "repeat_slopes", "slope_by_repeat_low95", "slope_by_repeat_high95",
]
LEVELS = KEY + ["condition", "x", "n", "mean", "sd", "mean_minus_line", "level_leverage",
                "slots", "attempts", "values"]


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = csv.DictReader(f)
        check(rows.fieldnames and len(set(rows.fieldnames)) == len(rows.fieldnames), "invalid CSV header")
        return list(rows)


def reconcile(source):
    plan = {row["slot"]: row for row in roster()}
    recorded, seen, by_slot = set(), set(), {}
    for row in read(source / "trials.csv"):
        key = row["slot"]
        check(key in plan and all(row[k] == str(v) for k, v in plan[key].items()),
              "trial differs from the E9 roster: " + key)
        check(key not in by_slot and row["status"] in ("ok", "invalid", "incomplete", "unattempted"),
              "ambiguous attempt history: " + key)
        recorded.add(key)
        if row["status"] != "unattempted":
            check(row["attempt"] and row["attempt"] not in seen, "duplicate or missing attempt")
            seen.add(row["attempt"])
        if row["status"] == "ok":
            check(row["finished"] == "True", "unfinished accepted trial")
            by_slot[key] = row
    check(recorded == set(plan), "trials.csv omits a planned slot")
    cells = {}
    for row in read(source / "stats.csv"):
        key = (row["condition"], row["metric"])
        check(key not in cells, "duplicate summary row")
        cells[key] = row
    missing, groups = [], {}
    for _, _, names, outcomes in SERIES:
        for name in names:
            slots = sorted(s for s, p in plan.items() if p["condition"] == name)
            rows = [by_slot[s] for s in slots if s in by_slot]
            check(len(slots) == 3, "unexpected replication")
            groups[name] = rows
            for metric in outcomes:
                present = [r for r in rows if r.get(metric, "") != ""]
                values = [float(r[metric]) for r in present]
                check(all(math.isfinite(v) and v >= 0 for v in values), "invalid " + metric)
                cell = cells.get((name, metric))
                if cell is not None:
                    check(int(cell["planned"]) == len(slots) and int(cell["evaluable"]) == len(rows)
                          and int(cell["n"]) == len(values) and
                          int(cell["absent_or_undefined"]) == len(rows) - len(values)
                          and sorted(json.loads(cell["attempts"])) == sorted(r["attempt"] for r in present),
                          f"counts or attempt IDs disagree for {name} {metric}")
                    for stat, expected in describe(values).items():
                        check(math.isclose(float(cell[stat]), expected, rel_tol=1e-10, abs_tol=1e-11),
                              f"summary mismatch for {name} {metric} {stat}")
                if cell is None or len(values) != len(slots):
                    missing.append(f"{name}/{metric}")
    coverage = dict(complete=len(by_slot) == len(plan) and not missing,
                    planned=len(plan), evaluable=len(by_slot),
                    outstanding_slots=sorted(set(plan) - set(by_slot)),
                    incomplete_cells=sorted(set(missing)),
                    sha256={name: hashlib.sha256((source / name).read_bytes()).hexdigest()
                            for name in ("trials.csv", "stats.csv")})
    return coverage, groups


def critical(df_lack, df_pure):
    """Exact F .95 quantile for numerator df 2, t squared for numerator df 1."""
    check((df_lack, df_pure) in ((1, 6), (2, 8)), "unsupported E9 design")
    if df_lack == 1:
        return T975[df_pure] ** 2
    return (df_pure / 2) * math.expm1(-2 * math.log(.05) / df_pure)


def screen(x, replicates):
    """One row per quantitative level, each with three physical trials."""
    k = len(x)
    check(k in (3, 4) and len(replicates) == k and list(x) == sorted(set(x)), "levels")
    check(all(len(y) == 3 and all(math.isfinite(v) for v in y) for y in replicates), "replicates")
    n = 3 * k
    means = list(map(mean, replicates))
    center = mean(x)
    response = mean(means)
    dx = [v - center for v in x]
    sxx = 3 * math.fsum(u*u for u in dx)
    def slope(ys):
        avg = mean(ys)
        return 3 * math.fsum(u * (v - avg) for u, v in zip(dx, ys)) / sxx
    b = slope(means)
    a = response - b * center
    residual = [m - (response + b*u) for u, m in zip(dx, means)]
    leverage = [3/n + 3*u*u/sxx for u in dx]
    pure = math.fsum((v - m)**2 for ys, m in zip(replicates, means) for v in ys)
    lack = 3 * math.fsum(r*r for r in residual)
    total = math.fsum((v - response)**2 for ys in replicates for v in ys)
    spread = max(means) - min(means)
    error = max(map(abs, residual))
    tolerance = 32 * math.ulp(max(map(abs, means)))
    if error <= tolerance:
        lack = 0.0
    df_lack, df_pure = k - 2, n - k
    fcrit = critical(df_lack, df_pure)
    f = (lack / df_lack) / (pure / df_pure) if pure else None
    status = ("detected" if f > fcrit else "not_detected") if pure else (
        "zero_pure_error_with_deviation" if lack else "zero_pure_error_no_deviation")
    r_squared = 1 - (lack + pure) / total if total else None
    fraction = error / spread if spread > tolerance else None
    if not total or fraction is None:
        decision = "no_level_contrast"
    elif status in ("detected", "zero_pure_error_with_deviation"):
        decision = "lack_of_fit"
    elif fraction > .10:
        decision = "large_level_deviation"
    elif r_squared < .90:
        decision = "weak_trial_fit"
    else:
        decision = "descriptive_line" if pure else "exact_grid"
    diagnostic = dict(min_x=min(x), max_x=max(x), df_lack=df_lack, df_pure=df_pure,
                      ss_lack=lack, ss_pure=pure, ss_total=total, f_lack=f, f_critical_95=fcrit,
                      lack_status=status, max_mean_error=error, level_mean_range=spread,
                      error_over_range=fraction, max_level_leverage=max(leverage),
                      r_squared=r_squared, decision=decision)
    coef = None
    if decision in ("descriptive_line", "exact_grid"):
        repeat_slopes = [slope(ys) for ys in zip(*replicates)]
        df = n - 2
        scale = T975[df] * math.sqrt((lack + pure) / df)
        ha = scale * math.sqrt(1/n + center*center/sxx)
        hb = scale / math.sqrt(sxx)
        sensitivity = describe(repeat_slopes)
        coef = dict(min_x=min(x), max_x=max(x), intercept=a, slope=b,
                    intercept_low95=a-ha, intercept_high95=a+ha,
                    slope_low95=b-hb, slope_high95=b+hb, r_squared=r_squared, residual_df=df,
                    interval_status="nominal" if pure else "degenerate_zero_residual_variance",
                    repeat_slopes=json.dumps(repeat_slopes),
                    slope_by_repeat_low95=sensitivity["mean_ci95_low"],
                    slope_by_repeat_high95=sensitivity["mean_ci95_high"])
    return diagnostic, coef, list(zip(residual, leverage))


def analyze(source, output):
    coverage, groups = reconcile(source)
    diagnostics, coefficients, levels = [], [], []
    if coverage["complete"]:
        for series, factor, names, outcomes in SERIES:
            trials = [groups[c] for c in names]
            fixed = {"placement", "maxpods", "pods", "rate", "updates", "rules",
                     "warmup_s", "duration_s"} - {factor}
            check(all(len({r[field] for rows in trials for r in rows}) == 1 for field in fixed),
                  "mixed E9 configurations")
            x = [float(rows[0][factor]) for rows in trials]
            for metric in outcomes:
                key = dict(series=series, x_field=factor, metric=metric, placement=trials[0][0]["placement"],
                           maxpods=trials[0][0]["maxpods"], levels=len(names), trials=3*len(names))
                y = [[float(r[metric]) for r in rows] for rows in trials]
                diagnostic, fit, details = screen(x, y)
                diagnostics.append({**key, **diagnostic})
                if fit is not None:
                    coefficients.append({**key, **fit})
                for value, name, rows, ys, (delta, h) in zip(x, names, trials, y, details):
                    levels.append(dict(**key, condition=name, x=value, n=len(rows), mean=mean(ys),
                                       sd=describe(ys)["sd"], mean_minus_line=delta, level_leverage=h,
                                       slots=json.dumps([r["slot"] for r in rows]),
                                       attempts=json.dumps([r["attempt"] for r in rows]),
                                       values=json.dumps(ys)))
        coverage.update(screened=len(diagnostics), lines=len(coefficients))
    output.mkdir(parents=True, exist_ok=False)
    if coverage["complete"]:
        write_rows(output / "diagnostics.csv", DIAGNOSTICS, diagnostics)
        write_rows(output / "coefficients.csv", COEFFICIENTS, coefficients)
        write_rows(output / "levels.csv", LEVELS, levels)
    (output / "coverage.json").write_text(json.dumps(coverage, indent=2, allow_nan=False) + "\n",
                                          encoding="utf-8")
    return coverage


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("analysis", type=Path, help="directory with trials.csv and stats.csv")
    parser.add_argument("out", type=Path, help="new output directory")
    args = parser.parse_args()
    state = analyze(args.analysis, args.out)
    print(f"{state['evaluable']}/{state['planned']} reconciled trials")
    raise SystemExit(0 if state["complete"] else 2)
