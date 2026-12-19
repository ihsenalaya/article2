"""Reproduce the v1.0.0 exec contrasts for R2.13 from four immutable local JSONL files."""
import argparse
import csv
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path
import random
import statistics

HERE = Path(__file__).resolve().parent
RAW = HERE / "history" / "raw"
OUTPUT = HERE / "history" / "replay"
COMMIT = "bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4"
PERF = "artifacts/experiments/performance/raw/"
LSM = "artifacts/bpf_lsm_enforcement_overhead/"
# Repository path, Git blob ID, independent file digest, all rows, exec rows.
SOURCES = {
    "F1": (PERF+"f1-paired-blocks.jsonl", "8b97b0c0a4a8e23ddbc3c83a9829997e11d66534",
           "6862021d702860a3862e1dead1d10a67d33a148b1d7a5a04cb25742057e354cf", 90, 30),
    "F3_original": (PERF+"f3-event-drop-check.jsonl", "9c343c29c5724c9bd00a7e71cb07f8a003900e7a",
                    "32e0aa948eff8d9c41c735e920b9de5f12a92b05d8aed98cd922314003deb571", 3, 1),
    "F3_inherited": (PERF+"f3-event-drop-check-task12-fixed.jsonl", "1aae6836d9073e955c1e93bc277500f289accfec",
                     "efc5ff0b4a634cc9ec5d2723be80e92cb7a449cf9b35a69d44db743ad8c94b0f", 3, 1),
    "F5": (LSM+"raw_results.jsonl", "c53c9e09a555144df77297ccfa25e8ee644e9e13",
           "09fc963a159d9a151c4ef765f85c360948dddaa0f231336f16a3e76eba9d8455", 360, 120)
}
SEEDS = {"F1": 20260814, "F5": 20260817}
F5_CONTRASTS = (("hook", "C1", "C0"), ("map", "C2", "C1"),
                ("enforcement", "C3", "C0"), ("full_vs_map", "C3", "C2"))


def require(ok, label):
    if not ok:
        raise ValueError(label)


def source_data(folder=RAW):
    raw, provenance = {}, []
    for key, (src, oid, digest, count, n_exec) in SOURCES.items():
        path = folder / Path(src).name
        require(path.is_file() and not path.is_symlink(), "missing source " + src)
        data = path.read_bytes()
        header = f"blob {len(data)}\0".encode("ascii")
        require(hashlib.sha256(data).hexdigest() == digest and
                hashlib.sha1(header+data).hexdigest() == oid, "archive identity " + src)
        lines = [json.loads(row) for row in data.splitlines()]
        field = "operation_class" if key == "F5" else "op"
        rows = [dict(line=i, **r) for i, r in enumerate(lines, 1) if r[field] == "exec"]
        require(len(lines) == count and len(rows) == n_exec, "archive size " + src)
        raw[key] = rows
        provenance.append(dict(experiment=key, tag="v1.0.0", commit=COMMIT, path=src,
                               git_blob=oid, sha256=digest, bytes=len(data), total_rows=count,
                               exec_rows=n_exec, first_exec_line=rows[0]["line"], last_exec_line=rows[-1]["line"]))
    return raw, provenance


def positive(t):
    return type(t) in (float, int) and math.isfinite(t) and t > 0


def f1_blocks(rows):
    require([r["block"] for r in rows] == list(range(1, 31)), "F1 block sequence")
    blocks = []
    for r in rows:
        n = r["n"]
        require(n == 2000 and r["op"] == "exec" and r["outcome"] == "success"
                and r["order"] in (0, 1), "F1 block")
        pair = dict(block=r["block"], line=r["line"], first=("ON", "OFF")[r["order"]],
                    git_commit=r["git_commit"], attempts_per_condition=n)
        for arm in ("on", "off"):
            seconds = r[arm+"_cpu_total_seconds"]
            elapsed = r[arm+"_wall_seconds"]
            errors = r[arm+"_n_errors"]
            require(positive(seconds) and positive(elapsed) and errors == 0, "F1 timing or errors")
            pair[arm+"_errors"] = errors
            pair[arm+"_cpu_us"] = seconds*1e6/n
            pair[arm+"_wall_us"] = elapsed*1e6/n
            require(math.isclose(pair[arm+"_cpu_us"], r[arm+"_usec_per_op"], abs_tol=1e-10,
                                 rel_tol=0), "F1 CPU denominator")
        for metric in ("cpu_us", "wall_us"):
            pair["delta_"+metric] = pair["on_"+metric]-pair["off_"+metric]
        require(math.isclose(pair["delta_cpu_us"], r["diff_usec_per_op"], abs_tol=1e-10,
                             rel_tol=0), "F1 paired difference")
        blocks.append(pair)
    return blocks


def f3_counts(raw):
    counts = []
    for key in ("F3_original", "F3_inherited"):
        r, = raw[key]
        require(r["op"] == "exec" and r["n"] == r["n_completed"] == 5000 and r["outcome"] == "success"
                and positive(r["cpu_total_seconds"]), "F3 run")
        require(all(type(r[k]) is int and r[k] >= 0 for k in
                    ("incorporated_count", "drop_count", "events_dropped_since_last_evidence")), "F3 counts")
        counts.append(dict(series=key, **r, incorporated_per_attempt=r["incorporated_count"]/r["n"]))
    return counts


def f5_blocks(rows):
    # The acquisition shuffle and the analysis bootstrap used separate PRNGs.
    order_rng = random.Random(SEEDS["F5"])
    require(len(rows) == 120, "F5 observation count")
    ids = ("node_id", "kernel", "pod_uid", "cgroup_id", "policy_generation")
    require(all(rows[0][k] and all(r[k] == rows[0][k] for r in rows) for k in ids), "F5 identity")
    timestamps = [datetime.fromisoformat(r["timestamp"]) for r in rows]
    require(all(t.utcoffset() is not None for t in timestamps)
            and all(a < b for a, b in zip(timestamps, timestamps[1:])), "F5 order")
    blocks = []
    for i in range(30):
        chunk = rows[4*i:4*i+4]
        triple = ["C1", "C2", "C3"]
        order_rng.shuffle(triple)
        conditions = ["C0"]+triple if order_rng.random() < 0.5 else triple+["C0"]
        require([r["condition"] for r in chunk] == conditions
                and all(r["block_id"] == i+1 for r in chunk), "F5 block or randomized order")
        block = dict(block=i+1, order=" ".join(conditions), attempts_per_condition=2000,
                     **{k:chunk[0][k] for k in ids})
        for r in chunk:
            require(r["operation_class"] == "exec" and r["excluded"] is False
                    and not r["exclusion_reason"] and r["operation_succeeded"] is True
                    and r["n_completed"] == r["n"] == 2000 and r["n_errors"] == 0
                    and positive(r["usec_per_op_cpu_total"]), "F5 exclusion, timing or errors")
            c = r["condition"]
            block[c+"_line"] = r["line"]
            block[c+"_cpu_us"] = r["usec_per_op_cpu_total"]
        for name, a, b in F5_CONTRASTS:
            block[name+"_cpu_us"] = block[a+"_cpu_us"]-block[b+"_cpu_us"]
        require(math.isclose(block["hook_cpu_us"]+block["map_cpu_us"]+block["full_vs_map_cpu_us"],
                             block["enforcement_cpu_us"], abs_tol=1e-10, rel_tol=0), "F5 sum")
        blocks.append(block)
    # Keep a constant column order regardless of the order of conditions in block 1.
    fields = list(blocks[0])[:3+len(ids)] + [
        c+suffix for c in ("C0", "C1", "C2", "C3") for suffix in ("_line", "_cpu_us")
    ] + [name+"_cpu_us" for name, _, _ in F5_CONTRASTS]
    return [{k:r[k] for k in fields} for r in blocks]


def summarize(series, blocks, contrasts):
    # Mirror the original exec stream, including F5 draws for hook and map
    # before enforcement. Within each contrast the unit is one paired block.
    seed = SEEDS[series]
    rng = random.Random(seed)
    n = len(blocks)
    require(n == 30, "incomplete paired series")
    summary = []
    for label, a, b in contrasts:
        values = [r[a+"_cpu_us"]-r[b+"_cpu_us"] for r in blocks]
        mu = statistics.mean(values)
        sd = statistics.stdev(values)
        means = sorted(sum(values[rng.randrange(n)] for _ in range(n))/n for _ in range(10_000))
        summary.append(dict(series=series, contrast=label, operation="exec", blocks=n,
                            treatment=a, reference=b,
                            mean_treatment_us=statistics.mean(r[a+"_cpu_us"] for r in blocks),
                            mean_reference_us=statistics.mean(r[b+"_cpu_us"] for r in blocks),
                            mean_delta_us=mu, sd_delta_us=sd, median_delta_us=statistics.median(values),
                            seed=seed, resamples=10_000, low95_us=means[250], high95_us=means[9749],
                            paired_hedges_g=(mu/sd)*(1-3/(4*(n-1)-1)) if sd else None))
    return summary


def csv_bytes(rows):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k:format(v, ".9f") if isinstance(v, float) else v for k, v in row.items()})
    return output.getvalue().encode("utf-8")


def tables():
    raw, sources = source_data()
    f1 = f1_blocks(raw["F1"])
    f5 = f5_blocks(raw["F5"])
    return {"sources.csv": sources, "f1-blocks.csv": f1,
            "f1-summary.csv": summarize("F1", f1, [("observation","on","off")]),
            "f3-counts.csv": f3_counts(raw), "f5-blocks.csv": f5,
            "f5-summary.csv": summarize("F5", f5, F5_CONTRASTS)}


def replay(write=None):
    results = tables()
    if write is not None:
        target = Path(write)
        target.mkdir(parents=True, exist_ok=False)
        for name, rows in results.items():
            (target/name).write_bytes(csv_bytes(rows))
    else:
        require({p.name for p in OUTPUT.iterdir()} == set(results), "unexpected replay file list")
        for name, rows in results.items():
            path = OUTPUT/name
            require(path.is_file() and not path.is_symlink()
                    and path.read_bytes() == csv_bytes(rows), "historical replay mismatch " + name)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", type=Path, help="write the historical tables to a new directory")
    args = parser.parse_args()
    out = replay(args.write)
    print("v1.0.0", COMMIT, "verified 4 input files and", len(out), "tables" if args.write is None else "generated tables")
    for row in (out["f1-summary.csv"][0], out["f5-summary.csv"][2]):
        print(f"{row['series']} {row['contrast']} ({row['blocks']} pairs) "
              f"{row['mean_delta_us']:.4f} us per exec, 95% CI [{row['low95_us']:.4f}, {row['high95_us']:.4f}]")
    initial, inherited = out["f3-counts.csv"]
    print("F3 separate 5000-attempt runs", initial["incorporated_count"], inherited["incorporated_count"])


if __name__ == "__main__":
    main()
