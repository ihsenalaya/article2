"""Reconcile the archived A1, A2 and A3 launch records from v1.0.0 offline."""
import argparse
import calendar
import csv
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path
import re
import statistics
from uuid import UUID

HERE = Path(__file__).resolve().parent
RAW = HERE / "history/raw"
OUTPUT = HERE / "history/replay"
COMMIT = "bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4"
ROOT = "artifacts/experiments/closure/"
# Git blob ID, SHA-256, byte count and line count (including headers).
SOURCES = {
    "raw/a1-nominal.jsonl": ("b64d5d6b6482745557e34d4e595b413fbeb135c2",
        "b35b03650a69f73f6be019beaa35a6900c21fa9446391ce6381858bc91d230c2", 31408, 30),
    "raw/a2-readiness-stress.jsonl": ("b980f460ae996aeef76b7b959225483a6243f55b",
        "1e0f0061ff35fe1967cb37f88ecf52de5b1f2bb41273754b64dc73e114d42783", 84841, 80),
    "raw/a3-concurrency.jsonl": ("ce99a02050e2f30219dc075e262052e228d654fd",
        "fe0b94c731879f21a97cdac22cc532cb1bc6261de106a655c9f2a2a99457ca6a", 317585, 305),
    "environment.json": ("4667d7c4b90a32115176a580df38c2b11d0d5734",
        "836d0ed5759c06330d7077e57f0283e1bca86bce4f7a167cfd37b48e06446e4c", 1606, 17),
    "experiment-config.json": ("e9796db69ac04f5b7f44468d53bebc9cc2b9937e",
        "65b2c0d5ed7d8f7af31b581e5268070264765cb4ad98195cbb3fbd400e35e650", 2159, 32),
    "processed/closure-summary-stats.csv": ("ae7263ad07d89b8ba6f969ee4bc51b62133741fc",
        "8e5c3ccbfc5c55b3488f4e6ddaa1426a54be555e413bd886cf70f963ccc738bf", 2904, 17),
    "exclusions.md": ("da49cdee6a3cbc6c9d2a484c1858cec9589cc672",
        "77c7ef64a7b3052a8661f7e4814fb65779d2325cefe20785e7943ed6127f60b1", 5348, 78),
}
NS = 1_000_000_000
MS = 1_000_000
DELAYS = (0, 50, 250, 1000)
LEVELS = (1, 10, 50)
MISSING_SLOTS = {2, 4, 5, 6, 13, 15, 16, 19, 38, 42, 46, 47}
ID_PATTERN = re.compile(r"closure-(a1|a2-d([0-9]+)|a3-c([0-9]+)-r([0-9]+))-([0-9]{3})-[0-9]+")
FIELDS = ("experiment", "condition", "delay_ms", "pod_uid", "run_id", "delta_pr_ns")


def require(ok, label):
    if not ok:
        raise ValueError(label)


def source_data(folder=RAW):
    files, sources = {}, []
    for path, (oid, digest, size, lines) in SOURCES.items():
        local = folder / Path(path).name
        require(local.is_file() and not local.is_symlink(), "missing source " + path)
        raw = local.read_bytes()
        header = f"blob {len(raw)}\0".encode("ascii")
        require(len(raw) == size and len(raw.splitlines()) == lines
                and hashlib.sha256(raw).hexdigest() == digest
                and hashlib.sha1(header + raw).hexdigest() == oid, "archive identity " + path)
        files[path] = raw.decode("utf-8")
        sources.append(dict(tag="v1.0.0", commit=COMMIT, path=ROOT+path, copy="raw/"+local.name,
                            git_blob=oid, sha256=digest, bytes=size, lines=lines))
    return files, sources


def utc_ns(value):
    """Preserve all fractional digits of RFC3339Nano timestamps in UTC."""
    match = re.fullmatch(r"([0-9T:-]{19})(?:\.([0-9]{1,9}))?Z", value)
    require(match, "UTC timestamp")
    base, fraction = match.groups()
    stamp = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(stamp.timetuple())*NS + int((fraction or "").ljust(9, "0"))


def uid(value):
    require(type(value) is str and str(UUID(value)) == value and UUID(value).int, "Pod UID")
    return value


def planned(config):
    a1, a2, a3 = [config[k] for k in ("A1_nominal", "A2_readiness_stress", "A3_concurrency")]
    require(a1["target_n"] == 30 and a2["target_n_per_delay"] == 20
            and tuple(a2["delays_ms"]) == DELAYS and tuple(a3["concurrency_levels"]) == LEVELS
            and a3["repetitions_per_level"] == 5, "archived plan")
    slots = {("a1-nominal", None, i) for i in range(1, 31)}
    slots.update((f"a2-delay-{d}ms", None, i) for d in DELAYS for i in range(1, 21))
    slots.update((f"a3-concurrency-{c}", rep, i)
                 for c in LEVELS for rep in range(1, 6) for i in range(1, c+1))
    return slots


def identity(src, exp, env):
    match = ID_PATTERN.fullmatch(src["run_id"])
    require(match and match[1][:2].upper() == exp, "unexpected run identifier")
    delay = int(match[2] or 0)
    concurrent = int(match[3]) if match[3] else None
    rep = int(match[4]) if match[4] else None
    condition = {"A1": "a1-nominal", "A2": f"a2-delay-{delay}ms",
                 "A3": f"a3-concurrency-{concurrent}"}[exp]
    require(src["condition"] == condition and src["delay_ms"] == delay
            and src["node_name"] == env["nodes"][1] and src["git_commit"] == env["git_commit"],
            "condition, build or node")
    return dict(experiment=exp, condition=condition, delay_ms=delay, concurrency=concurrent,
                repetition=rep, slot=int(match[5]), run_id=src["run_id"], pod_uid=uid(src["pod_uid"]))


def endpoints(src):
    """Reconstruct PR from the two raw monotonic endpoints before checking stored deltas."""
    t_c = src["first_observed_operation_monotonic_ns"]
    data = src.get("launcher")
    if data is None:
        require("launcher" not in src and "launcher_parse_error" not in src
                and src["outcome"] == "failed" and src["reason"] == "launcher_did_not_release_Completed"
                and t_c is None and "delta_pr_ns" not in src and "delta_rc_ns" not in src,
                "undocumented missing launcher record")
        generation = t_p = t_r = margin = rc = ready = started = released = checks = later = None
    else:
        generation = data["policy_generation"]
        require(src["outcome"] == "success" and not src["reason"]
                and data["policy_name"] == src["run_id"] and data["policy_namespace"] == "workloads"
                and data["applied_node_name"] == src["node_name"] and data["evidence_mode"] == "simulated"
                and type(generation) is int and generation > 0
                and generation == data["applied_policy_generation"], "launcher identity or generation")
        t_p = data["enforcement_ready_monotonic_ns"]
        t_r = data["gate_released_monotonic_ns"]
        require(all(type(t) is int and t > 0 for t in (t_p, t_r, t_c)), "archival timestamps")
        margin = t_r - t_p
        # RC reproduces a legacy cross-clock calculation solely for checking the source table.
        rc = t_c - t_r
        require(margin == src["delta_pr_ns"] and rc == src["delta_rc_ns"], "stored deltas")
        ready, started, released = (utc_ns(data[k]) for k in
                                    ("enforcement_ready_at", "gate_started_at", "gate_released_at"))
        require(ready % NS == 0 and released >= started, "archived wall clock")
        checks = released - started
        later = int(started >= ready + NS)
    return dict(outcome=src["outcome"], reason=src["reason"], launcher_present=int(data is not None),
                generation=generation, t_p_raw_ns=t_p, t_r_raw_ns=t_r, delta_pr_ns=margin,
                t_c_kernel_ns=t_c, archived_delta_rc_ns=rc, ready_wall_second_ns=ready,
                checks_start_wall_ns=started, release_wall_ns=released,
                checks_wall_ns=checks, checks_in_later_second=later)


def inventory(files):
    env = json.loads(files["environment.json"])
    require(env["enforcement_mode"].startswith("audit ") and "CLOCK_MONOTONIC_RAW" in env["clock_domains"],
            "historical measurement mode")
    pending = planned(json.loads(files["experiment-config.json"]))
    rows = []
    for src, raw in files.items():
        if not src.endswith(".jsonl"):
            continue
        exp = Path(src).name[:2].upper()
        for line, text in enumerate(raw.splitlines(), 1):
            entry = json.loads(text)
            keys = identity(entry, exp, env)
            slot = (keys["condition"], keys["repetition"], keys["slot"])
            require(slot in pending, "unplanned or duplicated slot")
            pending.remove(slot)
            rows.append(dict(file=Path(src).name, line=line, **keys, **endpoints(entry)))
    require(not pending and len(rows) == 415, "incomplete historical plan")
    for field in ("run_id", "pod_uid"):
        require(len(set(r[field] for r in rows)) == len(rows), "duplicated " + field)
    missing = {(r["condition"], r["repetition"], r["slot"]) for r in rows if r["delta_pr_ns"] is None}
    require(missing == {("a3-concurrency-50", 2, i) for i in MISSING_SLOTS}, "missing record roster")
    return rows


def percentile(values, p):
    """Linear interpolation at (n − 1) p/100, performed on integer nanoseconds."""
    ordered = sorted(values)
    i, r = divmod((len(ordered)-1)*p, 100)
    return (ordered[i]*(100-r) + (ordered[i+1]*r if r else 0))/100


def stats(values):
    require(values, "no values")
    out = dict(mean_ms=statistics.mean(values)/MS, median_ms=percentile(values, 50)/MS,
               sd_ms=statistics.stdev(values)/MS if len(values) > 1 else 0.0,
               min_ms=min(values)/MS, max_ms=max(values)/MS)
    out.update({f"p{p}_ms": percentile(values, p)/MS for p in (5, 25, 75, 95)})
    return out


def check_published(rows, text):
    """Cross-check the 16 archived summary rows, including the legacy RC arithmetic."""
    source = list(csv.DictReader(io.StringIO(text)))
    by_id = {r["condition"]: r for r in source}
    require(len(by_id) == len(source) == 16, "summary roster")
    output = []
    for condition in dict.fromkeys(r["condition"] for r in rows):
        group = [r for r in rows if r["condition"] == condition]
        for metric, field in (("delta_pr", "delta_pr_ns"), ("delta_rc", "archived_delta_rc_ns")):
            key = condition+"__"+metric
            require(key in by_id, "missing summary " + key)
            values = [r[field] for r in group if r[field] is not None]
            counts = dict(n_total_runs=len(group), n_with_value=len(values),
                          n_success=sum(r["outcome"] == "success" for r in group),
                          n_failed=sum(r["outcome"] == "failed" for r in group))
            metadata = dict(experiment=group[0]["experiment"], metric=metric)
            dist = stats(values)
            ref = by_id[key]
            require(all(ref[k] == str(v) for k, v in {**counts, **metadata}.items())
                    and all(math.isclose(float(ref[k]), v, rel_tol=0, abs_tol=1e-8)
                            for k, v in dist.items()), "published discrepancy " + key)
            output.append(dict(condition=key, **metadata, **counts, **dist))
    return output


def counts(rows):
    observed = [r["delta_pr_ns"] for r in rows if r["delta_pr_ns"] is not None]
    return dict(starts=len(rows), valid=len(observed), missing=len(rows)-len(observed),
                ordered=sum(n >= 0 for n in observed), negative=sum(n < 0 for n in observed),
                over_100ms=sum(n > 100*MS for n in observed), over_1s=sum(n > NS for n in observed))


def select_retained(rows):
    subset = [{k: r[k] for k in FIELDS} for r in rows if r["experiment"] in ("A1", "A2")]
    require(len(subset) == counts(subset)["valid"] == 110, "incomplete retained baseline")
    return subset


def retained():
    """Return one verified row per retained historical A1 or A2 Pod."""
    return select_retained(inventory(source_data()[0]))


def replacement(new):
    """Combine the 110 archived controls with the final 305 new A3 Pod records.

    Pass one approved attempt per planned Pod. A missing total is represented by
    None. A missing start of checks never invalidates an observed total.
    """
    new = list(new)
    require(len(new) == 305, "expected the 305 new A3 starts")
    rows = inventory(source_data()[0])
    fixed = select_retained(rows)
    used = {r["pod_uid"] for r in rows}
    for r in new:
        value = uid(r["pod_uid"])
        require(value not in used, "repeated or historical Pod UID")
        used.add(value)
        require(r["delta_pr_ns"] is None or type(r["delta_pr_ns"]) is int, "expected integer ns or None")
    return dict(retained=len(fixed), new_starts=len(new), new_valid=counts(new)["valid"],
                new_missing=counts(new)["missing"], **{"total_"+k: v for k, v in counts(fixed+new).items()})


def summary(group):
    return dict(**counts(group), **stats([r["delta_pr_ns"] for r in group if r["delta_pr_ns"] is not None]))


def tables():
    files, sources = source_data()
    rows = inventory(files)
    published = check_published(rows, files["processed/closure-summary-stats.csv"])
    fixed = select_retained(rows)
    groups = {exp: [r for r in rows if r["experiment"] == exp] for exp in ("A1", "A2", "A3")}
    groups.update(A1_A2=fixed, original_all=rows)
    totals = [dict(series=key, **summary(group)) for key, group in groups.items()]
    conditions = [dict(condition=key, **summary([r for r in rows if r["condition"] == key]))
                  for key in dict.fromkeys(r["condition"] for r in rows)]
    series = []
    for c in LEVELS:
        for i in range(1, 6):
            group = [r for r in groups["A3"] if r["concurrency"] == c and r["repetition"] == i]
            series.append(dict(concurrency=c, repetition=i, **summary(group)))
    slow = [r for r in groups["A3"] if r["concurrency"] == 50 and r["delta_pr_ns"] is not None
            and r["delta_pr_ns"] > NS]
    wall = [dict(concurrency=50, threshold_ns_exclusive=NS, n=len(slow),
                 checks_in_later_second=sum(r["checks_in_later_second"] for r in slow),
                 min_start_minus_ready_second_ns=min(r["checks_start_wall_ns"]-r["ready_wall_second_ns"]
                                                     for r in slow),
                 **stats([r["checks_wall_ns"] for r in slow]))]
    return {"sources.csv": sources, "inventory.csv": rows, "retained.csv": fixed,
            "missing.csv": [r for r in rows if r["delta_pr_ns"] is None],
            "published-check.csv": published, "totals.csv": totals, "conditions.csv": conditions,
            "a3-series.csv": series, "a3-over-1s.csv": slow, "a3-checks-wall.csv": wall}


def csv_bytes(rows):
    stream = io.StringIO(newline="")
    out = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
    out.writeheader()
    for row in rows:
        out.writerow({k: format(v, ".9f") if isinstance(v, float) else v for k, v in row.items()})
    return stream.getvalue().encode("utf-8")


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
    print("v1.0.0", COMMIT, "verified", len(SOURCES), "inputs and", len(out),
          "tables" if args.write is None else "generated tables")
    for row in out["totals.csv"]:
        print(row["series"], f"{row['valid']}/{row['starts']} observed, {row['over_100ms']} above 100 ms")
    row, = out["a3-checks-wall.csv"]
    print(f"50 Pods, {row['n']} above 1 s, median check duration {row['median_ms']:.6f} ms (wall clock)")


if __name__ == "__main__":
    main()
