"""R2.9. Reduce one selected record per Pod on the worker monotonic clock."""
from collections import defaultdict
import csv
from io import StringIO
from pathlib import Path

LEVELS = (1, 10, 50)
SERIES = tuple((n, r) for n in LEVELS for r in range(1, 6))
NS_MS = 1_000_000
ONE_SECOND = 1_000_000_000
STAGES = ("before_creation", "creation_to_start", "start_to_check")


def _int(value, label):
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a nonnegative integer")
    return value


def _bounds(value, label):
    if value is None:
        return None, None
    if isinstance(value, (tuple, list)) and len(value) == 2:
        low, high = (_int(x, label) for x in value)
        if low > high:
            raise ValueError(f"{label} has reversed bounds")
        return low, high
    point = _int(value, label)
    return point, point


def _lifecycle(created, started, end):
    """Project the feasible set creation <= start <= end onto its two axes."""
    cl, ch = created
    sl, sh = started
    if end is not None:
        if ch is not None:
            ch = min(ch, end)
        if sh is not None:
            sh = min(sh, end)
    if cl is not None and sl is not None:
        ch, sl = min(ch, sh), max(sl, cl)
    if (cl is not None and ch < cl) or (sl is not None and sh < sl):
        raise ValueError("infeasible creation, start and check/release order")
    return cl, ch, sl, sh


def _stage_bounds(feasible, p, pre):
    """Sharp marginal bounds on the partition of the post-readiness, pre-check wait."""
    if pre is None or None in feasible:
        return ((None, None),) * len(STAGES)
    cl, ch, sl, sh = (min(pre, max(0, t-p)) for t in feasible)
    # Intersecting event intervals allow coincident creation and start.
    bounds = ((cl, ch), (max(0, sl-ch), sh-cl), (pre-sh, pre-sl))
    if not (sum(a for a, _ in bounds) <= pre <= sum(b for _, b in bounds)):
        raise ArithmeticError("stage bounds do not enclose pre-check delay")
    return bounds


def measure(row):
    """Keep the original event bounds and the exact per-Pod decomposition in ns."""
    pod = {field: row[field] for field in ("concurrency", "repetition", "attempt", "uid",
                                          "generation", "boot_id")}
    for label in ("attempt", "uid", "boot_id"):
        if not isinstance(pod[label], str) or not pod[label].strip():
            raise ValueError(f"missing {label}")
    for label in ("concurrency", "repetition", "generation"):
        _int(pod[label], label)
    pod.update(name=row.get("name"), reason=row.get("reason"))
    events = ("tp_ns", "ts_ns", "tr_ns", "created_ns", "started_ns")
    pod["missing"] = ",".join(key for key in (*events, "main_ns") if row.get(key) is None)
    for key in events[:3]:
        pod[key] = None if row[key] is None else _int(row[key], key)
    p, s, r = (pod[k] for k in events[:3])
    if r is not None and any(t is not None and t > r for t in (p, s)):
        raise ValueError("release precedes readiness or first check")
    created = _bounds(row["created_ns"], "created_ns")
    started = _bounds(row["started_ns"], "started_ns")
    pod["created_lo_ns"], pod["created_hi_ns"] = created
    pod["started_lo_ns"], pod["started_hi_ns"] = started
    end = s if s is not None else r
    main = row.get("main_ns")
    if main is not None:
        _int(main, "main_ns")
        if end is not None and main > end:
            raise ValueError("launcher main starts after first check or release")
        end = main
    pod["main_ns"] = main
    feasible = _lifecycle(created, started, end)
    total = r-p if r is not None and p is not None else None
    pre = residual = None
    if total is not None and s is not None:
        pre, residual = max(0, s-p), r-max(p, s)
        if total != pre + residual:
            raise ArithmeticError("component sum differs from total margin")
    pod.update(total_ns=total, pre_ns=pre, residual_ns=residual,
               over_1s=None if total is None else int(total > ONE_SECOND))
    for stage, (low, high) in zip(STAGES, _stage_bounds(feasible, p, pre)):
        pod[stage+"_lo_ns"], pod[stage+"_hi_ns"] = low, high
    init = None
    if main is not None and pod["start_to_check_lo_ns"] is not None:
        init = max(0, s-max(p, main))
    pod["main_to_check_ns"] = init
    for side in ("lo", "hi"):
        remaining = pod[f"start_to_check_{side}_ns"]
        pod[f"start_to_main_{side}_ns"] = None if init is None else remaining-init
    return pod


def _quantile_ms(values, pct=50):
    """Linear order-statistic interpolation as in numpy.percentile (type 7)."""
    if not values:
        return None
    ordered = sorted(values)
    i, rem = divmod(pct*(len(values)-1), 100)
    j = min(i+1, len(values)-1)
    return ((100-rem)*ordered[i] + rem*ordered[j]) / (100*NS_MS)


def summarize(pods, concurrency, repetition=None, long_only=False):
    """Pool Pods at each level, preserving separate denominators for each statistic."""
    available = [p for p in pods if p["total_ns"] is not None]
    long = [p for p in available if p["over_1s"]]
    selected = long if long_only else available
    paired = [p for p in selected if p["residual_ns"] is not None]
    stages = [p for p in paired if p["before_creation_lo_ns"] is not None]
    with_main = [p for p in stages if p["main_to_check_ns"] is not None]
    total = [p["total_ns"] for p in selected]
    positive = [p["pre_ns"] for p in paired if p["pre_ns"] > 0]
    residual = [p["residual_ns"] for p in paired]
    combined = sum(p["total_ns"] for p in paired)
    summary = dict(
        concurrency=concurrency, repetition=repetition,
        attempt=pods[0]["attempt"] if repetition is not None else None,
        n_requested=len(pods), n_available=len(available), n_long=len(long),
        n_total=len(selected), n_decomposed=len(paired), n_pre_positive=len(positive),
        n_pre_gt_residual=sum(p["pre_ns"] > p["residual_ns"] for p in paired),
        n_residual_gt_1s=sum(r > ONE_SECOND for r in residual), n_stages=len(stages),
        n_main=len(with_main),
        total_median_ms=_quantile_ms(total), total_p95_ms=_quantile_ms(total, 95),
        pre_positive_median_ms=_quantile_ms(positive),
        residual_median_ms=_quantile_ms(residual), residual_p95_ms=_quantile_ms(residual, 95),
        residual_max_ms=max(residual)/NS_MS if residual else None,
        paired_total_ns=combined if paired else None,
        paired_pre_ns=sum(positive) if paired else None,
        paired_residual_ns=sum(residual) if paired else None,
        residual_share_pct=100*sum(residual)/combined if combined else None,
    )
    for stage in STAGES:
        for side in ("lo", "hi"):
            values = [p[f"{stage}_{side}_ns"] for p in stages]
            summary[f"{stage}_median_{side}_ms"] = _quantile_ms(values)
    stage_total = sum(p["total_ns"] for p in stages)
    summary["n_ready_before_cgroup"] = sum(p["before_creation_lo_ns"] > 0 for p in stages)
    for side in ("lo", "hi"):
        before = sum(p[f"before_creation_{side}_ns"] for p in stages)
        summary[f"before_creation_share_{side}_pct"] = 100*before/stage_total if stage_total else None
    for side in ("lo", "hi"):
        values = [p[f"start_to_main_{side}_ns"] for p in with_main]
        summary[f"start_to_main_median_{side}_ms"] = _quantile_ms(values)
    summary["main_to_check_median_ms"] = _quantile_ms([p["main_to_check_ns"] for p in with_main])
    return summary


def _csv(records):
    buf = StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=list(records[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(records)
    return buf.getvalue().encode("utf-8")


def _ms(value):
    if value is None:
        return "—"
    if 0 < value < .001:
        return f"{value:.3g}"
    return f"{value:.3f}"


def _id(row):
    return f"| {row['concurrency']} | {row['repetition'] or 'All'} | "


def _range(group, key):
    a, b = (group[f"{key}_median_{side}_ms"] for side in ("lo", "hi"))
    return _ms(a) if a == b else f"[{a}, {b}]"


def _tables(groups, long, count):
    text = [
        "# A3 · Policy readiness to release",
        "",
        f"The {len(SERIES)} series cover {sum(r['n_requested'] for r in groups[:3])} Pod starts. "
        f"{count} have measurable margins. Together with the 110 A1–A2 measurements, "
        f"the cooperative sample contains {110+count} margins. All distributions below use A3 alone.",
        "",
        "All durations are in milliseconds. Each pooled row uses individual Pods from five "
        "series. A dash indicates an undefined statistic. See a3_pods.csv for missing fields and "
        "reasons. No valid duration is excluded on magnitude.",
        "",
        "## All starts",
        "",
        "The total runs from readiness to release. Pre-check delay counts only time after readiness. "
        "Its median uses strictly positive delays. The residual starts once both readiness and "
        "checking have occurred. Its denominator includes zero pre-check delays.",
        "",
        "| Pods | Rep. | Total n / starts | Total median | Total p95 | Paired n | Pre > 0 n | Positive median | Residual median | Residual p95 | Total > 1 s n |",
        "|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for g in groups:
        text.append(_id(g) + f"{g['n_total']} / {g['n_requested']} | {_ms(g['total_median_ms'])} | "
                    f"{_ms(g['total_p95_ms'])} | {g['n_decomposed']} | {g['n_pre_positive']} | "
                    f"{_ms(g['pre_positive_median_ms'])} | {_ms(g['residual_median_ms'])} | "
                    f"{_ms(g['residual_p95_ms'])} | {g['n_long']} |")
    text += [
        "", "## Margins strictly over one second", "",
        "The count over one second uses all measurable margins. Other columns use paired "
        "Pods in this subset. The residual share divides summed residual time by summed total "
        "time for these same Pods. A longer pre-check delay means that it exceeded the residual.",
        "",
        "| Pods | Rep. | Over 1 s / valid | Paired n | Pre > 0 n | Longer pre n | Residual median | Residual p95 | Residual max | Residual > 1 s n | Residual share % |",
        "|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for g in long:
        text.append(_id(g) + f"{g['n_long']} / {g['n_available']} | {g['n_decomposed']} | "
                    f"{g['n_pre_positive']} | {g['n_pre_gt_residual']} | "
                    f"{_ms(g['residual_median_ms'])} | {_ms(g['residual_p95_ms'])} | "
                    f"{_ms(g['residual_max_ms'])} | {g['n_residual_gt_1s']} | "
                    f"{_ms(g['residual_share_pct'])} |")
    text += [
        "", "## Where the pre-check delay falls for margins over one second", "",
        "Each interval bounds a stage median among paired Pods with both lifecycle events. "
        "Only the portion after readiness and before checking enters each stage. The stage "
        "medians need not sum to the median pre-check delay. Bounds describe timestamp "
        "uncertainty. They do not measure sampling uncertainty.",
        "",
        "| Pods | Rep. | Staged n / paired | Before creation | Creation to start | Start to first check |",
        "|---:|:---:|---:|---:|---:|---:|",
    ]
    for g in long:
        cells = [_range(g, stage) for stage in STAGES]
        text.append(_id(g) + f"{g['n_stages']} / {g['n_decomposed']} | " + " | ".join(cells) + " |")
    text += [
        "", "## Startup within the launcher for margins over one second", "",
        "Where the entry to main was recorded, split the post-readiness portion of the "
        "last stage again. The first interval ends at main entry. The second runs up to the "
        "first check and includes client initialization. Both columns report medians.",
        "",
        "| Pods | Rep. | With entry / staged | Start to main | Main to first check |",
        "|---:|:---:|---:|---:|---:|",
    ]
    for g in long:
        text.append(_id(g) + f"{g['n_main']} / {g['n_stages']} | "
                    f"{_range(g, 'start_to_main')} | {_ms(g['main_to_check_median_ms'])} |")
    return ("\n".join(text) + "\n").encode("utf-8")


def analyze(rows, dest):
    """Write all tables and both figure formats, retaining explicit missing timestamps."""
    from figure import render

    by_series = defaultdict(list)
    uids = set()
    for row in rows:
        try:
            pod = measure(row)
        except (ValueError, KeyError) as exc:
            raise ValueError(f"Pod {row.get('uid')}: {exc}") from exc
        if pod["uid"] in uids:
            raise ValueError(f"duplicate UID {pod['uid']}")
        uids.add(pod["uid"])
        by_series[pod["concurrency"], pod["repetition"]].append(pod)
    if set(by_series) != set(SERIES):
        raise ValueError("expected repetitions 1..5 at each of 1, 10 and 50 Pods")
    for (n, rep), batch in by_series.items():
        if len(batch) != n:
            raise ValueError(f"expected {n} Pods at repetition {rep}, got {len(batch)}")
        if len({(p["attempt"], p["boot_id"]) for p in batch}) != 1:
            raise ValueError(f"inconsistent attempt or boot identity at {n} Pods, repetition {rep}")
        batch.sort(key=lambda p: p["uid"])
    pods = [p for key in SERIES for p in by_series[key]]
    groups = [(n, None, [p for p in pods if p["concurrency"] == n]) for n in LEVELS]
    groups.extend((n, rep, by_series[n, rep]) for n, rep in SERIES)
    all_rows = [summarize(batch, n, rep) for n, rep, batch in groups]
    long = [summarize(batch, n, rep, long_only=True) for n, rep, batch in groups]
    levels, series = all_rows[:len(LEVELS)], all_rows[len(LEVELS):]
    count = sum(r["n_total"] for r in levels)
    svg, pdf = render(levels, long[:len(LEVELS)])
    outputs = {"a3_pods.csv": _csv(pods), "a3_series.csv": _csv(series),
               "a3_levels.csv": _csv(levels), "a3_long.csv": _csv(long),
               "tables.md": _tables(all_rows, long, count), "summary.svg": svg, "summary.pdf": pdf}
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for filename, data in outputs.items():
        (dest / filename).write_bytes(data)
    return dict(levels=levels, series=series, long=long, cooperative_n=110+count)


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rows", type=Path, help="JSON array with one record per planned Pod")
    parser.add_argument("dest", type=Path)
    args = parser.parse_args()
    analyze(json.loads(args.rows.read_text(encoding="utf-8")), args.dest)
