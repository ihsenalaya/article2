"""F1 paired CPU decomposition. All inputs are measured deltas from closed trials."""
import csv
import hashlib
import io
import json
from pathlib import Path
import random
from statistics import median, stdev

N_BLOCKS, OPERATIONS, RESAMPLES, SEED = 30, 2000, 10000, 20261219
BLOCKS = range(1, N_BLOCKS + 1)
VARIANTS = ("original", "inherited")
MODES = ("C0", "C1", "C2", "C3")
COMPONENTS = (("execve", "C1", "C0"), ("associated_calls", "C2", "C1"),
              ("event_emission", "C3", "C2"), ("total", "C3", "C0"))
LABELS = {"execve": "execve", "associated_calls": "Associated calls",
          "event_emission": "Event emission", "total": "Total", "generator_effect": "Stream effect"}
COUNTS = ("attempted", "completed", "errors")
CPU = ("self_user_us", "self_sys_us", "children_user_us", "children_sys_us")
FIELDS = ("block", "position", "variant", "mode", "attempt", *COUNTS, *CPU, "wall_ns")
DELTAS = (*CPU, "cpu_total_us", "wall_ns")
OUTPUTS = ("trials.csv", "cells.csv", "blocks.csv", "estimates.csv",
           "bootstrap.json", "tables.md", "summary.svg", "summary.pdf")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def per_attempt(row):
    row["cpu_us_per_attempt"] = row["cpu_total_us"] / OPERATIONS
    row["wall_us_per_attempt"] = row["wall_ns"] / (1000 * OPERATIONS)
    return row


def validate(rows):
    """Validate identities, design and counts. Keep all measured operation errors."""
    data = {}
    seen, order = set(), set()
    for r in rows:
        check(isinstance(r, dict) and all(k in r for k in FIELDS), "incomplete measurement")
        for k in ("block", "position", *COUNTS, *CPU, "wall_ns"):
            check(type(r[k]) is int and r[k] >= 0, f"invalid {k}")
        block, pos = r["block"], r["position"]
        check(block in BLOCKS and 1 <= pos <= 8 and (block, pos) not in order, "block or position")
        order.add((block, pos))
        var, mode = r["variant"], r["mode"]
        check(var in VARIANTS and mode in MODES and (block, var, mode) not in data, "block cell")
        a = r["attempt"]
        check(isinstance(a, str) and a and a.strip() == a and a.isprintable() and a not in seen,
              "invalid or repeated measurement ID")
        seen.add(a)
        check(r["attempted"] == r["completed"]+r["errors"] == OPERATIONS, "attempt counts")
        check(r["wall_ns"] > 0, "wall duration")
        row = {k:r[k] for k in FIELDS}
        row.update(self_us=sum(r[k] for k in CPU[:2]), children_us=sum(r[k] for k in CPU[2:]),
                   cpu_total_us=sum(r[k] for k in CPU))
        data[block, var, mode] = per_attempt(row)
    check(len(data) == N_BLOCKS*8, "expected 30 complete blocks")
    return sorted(data.values(), key=lambda r: (r["block"], r["position"]))


def contrasts(trials):
    """Use integers to check the identity separately for every resource counter."""
    lookup = {(r["block"], r["variant"], r["mode"]):r for r in trials}
    out = []
    for b in BLOCKS:
        totals = []
        for var in VARIANTS:
            parts = []
            for name, high, low in COMPONENTS:
                hi, lo = lookup[b, var, high], lookup[b, var, low]
                delta = {k:hi[k]-lo[k] for k in DELTAS}
                if name == "total":
                    check(all(sum(p[k] for p in parts) == delta[k] for k in DELTAS),
                          f"decomposition mismatch, block {b}, {var}")
                    totals.append(delta)
                else:
                    parts.append(delta)
                out.append(per_attempt(dict(block=b, variant=var, contrast=name,
                                            difference=high+" - "+low,
                                            positive_attempts=[hi["attempt"]],
                                            negative_attempts=[lo["attempt"]], **delta)))
        effect = {k:totals[0][k]-totals[1][k] for k in DELTAS}
        pos = [lookup[b, "original", "C3"], lookup[b, "inherited", "C0"]]
        neg = [lookup[b, "original", "C0"], lookup[b, "inherited", "C3"]]
        check(all(effect[k] == sum(r[k] for r in pos)-sum(r[k] for r in neg) for k in DELTAS),
              f"generator effect mismatch, block {b}")
        out.append(per_attempt(dict(block=b, variant="original_minus_inherited",
                                    contrast="generator_effect", difference="original total - inherited total",
                                    positive_attempts=[r["attempt"] for r in pos],
                                    negative_attempts=[r["attempt"] for r in neg], **effect)))
    return out


def draws():
    """A single common matrix of resampled block indices for every endpoint."""
    rng = random.Random(SEED)
    return [bytes(rng.randrange(N_BLOCKS) for _ in BLOCKS) for _ in range(RESAMPLES)]


def interval(values, matrix, divisor):
    """Type 7 percentiles of bootstrap means, interpolated on integer sums."""
    check(len(values) == N_BLOCKS and len(matrix) == RESAMPLES, "bootstrap dimensions")
    sums = sorted(sum(map(values.__getitem__, sample)) for sample in matrix)

    def endpoint(p):
        rank, remainder = divmod((RESAMPLES-1)*p, 40)
        return (sums[rank]*(40-remainder) + sums[rank+1]*remainder) / (40*N_BLOCKS*divisor)

    return endpoint(1), endpoint(39)


def summary(rows, matrix):
    check([r["block"] for r in rows] == list(BLOCKS), "nonaligned series")
    stats = {"n_blocks": N_BLOCKS}
    for label, field, scale in (("cpu", "cpu_total_us", OPERATIONS),
                                ("wall", "wall_ns", OPERATIONS*1000)):
        values = [r[field] for r in rows]
        low, high = interval(values, matrix, scale)
        for key, value in (("mean", sum(values)/(scale*N_BLOCKS)), ("low95", low), ("high95", high),
                           ("sd", stdev(values)/scale), ("median", median(values)/scale),
                           ("min", min(values)/scale), ("max", max(values)/scale)):
            stats[f"{label}_{key}_us"] = value
    return stats


def statistics(trials, differences):
    matrix = draws()
    cells, estimates = [], []
    for var in VARIANTS:
        for mode in MODES:
            rows = [r for r in trials if r["variant"] == var and r["mode"] == mode]
            counts = {k:sum(r[k] for r in rows) for k in COUNTS}
            cells.append(dict(variant=var, mode=mode, **counts, **summary(rows, matrix)))
    for row in differences[:9]:
        rows = [r for r in differences if r["variant"] == row["variant"] and r["contrast"] == row["contrast"]]
        estimates.append(dict(variant=row["variant"], contrast=row["contrast"], difference=row["difference"],
                              **summary(rows, matrix)))
    manifest = dict(blocks=N_BLOCKS, resamples=RESAMPLES, seed=SEED, block_size=8,
                    operation_denominator=OPERATIONS, replacement=True,
                    index_method="Python random.Random(seed).randrange(30), 30 draws per replicate",
                    indices_sha256=hashlib.sha256(b"".join(matrix)).hexdigest(),
                    index_encoding="Zero-based bytes in replicate order, block 1 encoded as 0",
                    interval="Pointwise 95% percentile bootstrap of means, type 7 interpolation")
    return cells, estimates, manifest


def csv_file(rows):
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k:json.dumps(v, separators=(",", ":"), ensure_ascii=False) if isinstance(v, list) else v
                         for k, v in row.items()})
    return text.getvalue().encode("utf-8")


def verdict(effect):
    if effect["cpu_low95_us"] > 0:
        return "The interval lies above zero, supporting lower CPU overhead with inherited streams in these blocks."
    if effect["cpu_high95_us"] < 0:
        return "The interval lies below zero, supporting higher CPU overhead with inherited streams in these blocks."
    return ("The interval includes zero. These data establish neither a reduction in CPU overhead "
            "with inherited streams nor equivalence.")


def number(x):
    return f"{x:.3f}" if x == 0 or abs(x) >= .001 else f"{x:.3g}"


def table(cells, estimates, counts):
    def entry(r, key):
        x, lo, hi = [number(r[f"{key}_{k}_us"]) for k in ("mean", "low95", "high95")]
        return f"{x} [{lo}, {hi}]"

    lines = [
        "# R2.13 · F1 audit-mode CPU decomposition",
        "",
        f"Across 30 complete blocks, 240 measurements recorded **{counts['attempted']:,} attempts**, "
        f"{counts['completed']:,} completions and {counts['errors']:,} errors. Each trial attempted "
        "2,000 launches of `/bin/true`. Each block supplies all eight generator and configuration combinations.",
        "",
        "Each estimate is a mean in microseconds per attempt followed by a pointwise 95% bootstrap interval. "
        "The CPU measure sums user and system time for the generator and its reaped children. "
        "It excludes the agent's own user-space CPU. Elapsed time is reported separately. "
        "All attempts contribute to the denominator, including failed launches.",
        "",
        "## Trial conditions",
        "",
        "Original leaves child streams unspecified. Inherited passes all three standard streams from the parent. "
        "In C0 the agent and tracepoints remain active and the tested cgroup lacks a configuration. "
        "C1 adds path reading and rule evaluation for `execve`. C2 adds associated calls, including `open` "
        "and `openat`. C3 adds event construction, reservation and submission to the ring buffer.",
        "",
        "| Generator | Mode | Attempts | Completed | Errors | CPU (µs) | Elapsed (µs) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |"
    ]
    for r in cells:
        lines.append(f"| {r['variant'].title()} | {r['mode']} | {r['attempted']:,} | {r['completed']:,} | "
                     f"{r['errors']:,} | {entry(r, 'cpu')} | {entry(r, 'wall')} |")
    lines += ["", "## Within-block differences", "",
              "| Generator | Quantity | Difference | CPU (µs) | Elapsed (µs) |",
              "| --- | --- | --- | ---: | ---: |"]
    for r in estimates:
        variant = "Both" if r["contrast"] == "generator_effect" else r["variant"].title()
        lines.append(f"| {variant} | {LABELS[r['contrast']]} | {r['difference']} | "
                     f"{entry(r, 'cpu')} | {entry(r, 'wall')} |")
    lines += [
        "",
        "Within all 60 block and generator combinations the three CPU increments sum exactly to C3 − C0 "
        "before rounding. The same identity holds for elapsed time. The allocation of cost depends on the "
        "order in which features enter C1, C2 and C3. Confidence limits for the total come from the total "
        "in each sampled block. Summing separate confidence limits would ignore covariance.",
        "",
        "The stream effect subtracts the inherited C3 − C0 overhead from the original C3 − C0 overhead. "
        + verdict(estimates[-1]),
        "",
        "The historical F1 estimate of 75.69 µs per launch provides context. The new decomposition uses "
        "the measured totals in these blocks. F5 uses a distinct BPF-LSM reference and contributes no term. "
        "Separate profiling counts alone cannot allocate CPU time to individual system calls.",
        "",
        "## Reproduction and figure caption",
        "",
        f"The [bootstrap specification](bootstrap.json) records the seed {SEED}. Each of 10,000 replicates "
        "samples 30 whole blocks with replacement. All contrasts and conditions share each draw. "
        "Intervals use the 2.5th and 97.5th percentiles with linear interpolation. "
        "The 30 blocks are the statistical units. No multiplicity adjustment was applied.",
        "",
        "The [trial order](trials.csv) maps block and position to measurement ID and raw counter deltas. "
        "The [paired records](blocks.csv) list positive and negative source IDs for every difference. "
        "The [condition summaries](cells.csv) and [contrast summaries](estimates.csv) also report sample "
        "standard deviations, medians and ranges.", "",
        "**Figure F1.** Mean CPU increments per attempted execution in audit mode. Markers give means across "
        "30 blocks and horizontal lines give pointwise 95% whole-block bootstrap intervals. The final row "
        "shows the difference between the two total overheads. Positive values on that row favor inheritance. "
        "All plotted values are available in [estimates.csv](estimates.csv).",
        "",
        "![F1 CPU increments and stream effect](summary.svg)", "",
        "[Print figure](summary.pdf)", ""
    ]
    return "\n".join(lines).encode("utf-8")


def analyze(rows, dest):
    """Validate all 240 inputs, then write new tables and figures in dest."""
    from figure import render
    path = Path(dest)
    for name in OUTPUTS:
        if (path/name).exists():
            raise FileExistsError(path/name)
    trials = validate(rows)
    diffs = contrasts(trials)
    cells, estimates, manifest = statistics(trials, diffs)
    counts = {k:sum(r[k] for r in trials) for k in COUNTS}
    svg, pdf = render(estimates)
    payloads = (csv_file(trials), csv_file(cells), csv_file(diffs), csv_file(estimates),
                (json.dumps(manifest, indent=2, sort_keys=True)+"\n").encode("utf-8"),
                table(cells, estimates, counts), svg, pdf)
    path.mkdir(parents=True, exist_ok=True)
    for name, data in zip(OUTPUTS, payloads, strict=True):
        with (path/name).open("xb") as f:
            f.write(data)
    return dict(blocks=N_BLOCKS, measurements=len(trials), **counts, identities_checked=2*N_BLOCKS,
                seed=SEED, resamples=RESAMPLES, cells=cells, estimates=estimates)
