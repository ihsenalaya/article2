"""Replay one fixed-count exec result from the corrected Go perf-workload generator."""

import argparse
import json
import math
from pathlib import Path

SINGLE = "attempted operations; process self + waited children"
GROUP = "attempted operations; one process-wide window, self + waited children"
UNAVAILABLE = "unavailable per goroutine; see process-wide aggregate"
CPU = {"cpu_user_seconds", "cpu_sys_seconds", "cpu_total_seconds"}
COMMON = {"op", "n", "cpu_denominator", "wall_seconds", "attempts_per_second",
          "completed_per_second"} | CPU
WORKER = COMMON | {"class_counts", "network_target", "worker", "n_completed",
                   "n_errors", "ops_per_second", "usec_per_op_cpu_total",
                   "max_rss_kb_before", "max_rss_kb_after", "max_rss_kb_delta"}
AGGREGATE = COMMON | {"concurrency", "total_ops", "total_errors", "total_attempts",
                      "usec_per_attempt_cpu_total", "agg_ops_per_second", "workers"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def nonfinite(token):
    raise ValueError(f"non-finite JSON number {token}")


def fields(row, expected, label):
    require(type(row) is dict and row.keys() == expected, f"{label} schema mismatch")


def count(row, key, expected=None):
    value = row[key]
    require(type(value) is int and value >= 0, f"invalid {key}")
    require(expected is None or value == expected, f"inconsistent {key}")
    return value


def scalar(row, key):
    value = row[key]
    require(type(value) in (float, int) and math.isfinite(value) and value >= 0, f"invalid {key}")
    return float(value)


def compare(row, key, expected):
    require(math.isclose(scalar(row, key), expected, rel_tol=1e-12, abs_tol=0), f"inconsistent {key}")


def rates(row, attempted, completed, group):
    wall = scalar(row, "wall_seconds")
    require(wall > 0, "wall_seconds must be positive")
    compare(row, "attempts_per_second", attempted / wall)
    compare(row, "completed_per_second", completed / wall)
    # The two legacy aliases use different numerators when execution fails.
    if group:
        compare(row, "agg_ops_per_second", completed / wall)
    else:
        compare(row, "ops_per_second", attempted / wall)
    return wall


def worker(row, index, n, grouped):
    fields(row, WORKER, f"worker {index}")
    require(row["op"] == "exec", "expected exec worker")
    count(row, "n", n)
    count(row, "worker", index)
    require(type(row["network_target"]) is str, "invalid network metadata")
    rss = [row["max_rss_kb_" + key] for key in ("before", "after", "delta")]
    require(all(type(x) is int for x in rss) and min(rss[:2]) >= -1
            and rss[1] - rss[0] == rss[2], "invalid RSS metadata")
    done = count(row, "n_completed")
    errors = count(row, "n_errors")
    require(done + errors == n, "worker attempts do not reconcile")
    fields(row["class_counts"], {"exec"}, "operation classes")
    c = row["class_counts"]["exec"]
    fields(c, {"attempted", "succeeded", "errors"}, "exec counts")
    count(c, "attempted", n)
    count(c, "succeeded", done)
    count(c, "errors", errors)
    if grouped:
        require(row["cpu_denominator"] == UNAVAILABLE, "unexpected worker CPU denominator")
        require(all(row[k] is None for k in CPU | {"usec_per_op_cpu_total"}),
                "per-worker CPU must be null in a concurrent run")
    return done, errors, rates(row, n, done, False)


def _validate(raw, concurrency, n_per_worker):
    require(type(concurrency) is int and concurrency in (1, 2, 4, 8), "invalid concurrency")
    require(type(n_per_worker) is int and 0 < n_per_worker <= (2**63 - 1) // concurrency,
            "invalid n_per_worker")
    if isinstance(raw, (bytes, str)):
        raw = json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)
    n = n_per_worker
    attempts = n * concurrency
    if concurrency == 1:
        completed, errors, wall = worker(raw, 0, n, False)
        label, per_attempt = SINGLE, "usec_per_op_cpu_total"
    else:
        fields(raw, AGGREGATE, "aggregate")
        require(raw["op"] == "exec", "expected exec aggregate")
        count(raw, "n", n)
        count(raw, "concurrency", concurrency)
        count(raw, "total_attempts", attempts)
        require(type(raw["workers"]) is list and len(raw["workers"]) == concurrency,
                "unexpected number of workers")
        workers = [worker(row, i, n, True) for i, row in enumerate(raw["workers"])]
        completed = count(raw, "total_ops", sum(t[0] for t in workers))
        errors = count(raw, "total_errors", sum(t[1] for t in workers))
        wall = rates(raw, attempts, completed, True)
        require(all(t[2] <= wall for t in workers), "worker duration exceeds group duration")
        label, per_attempt = GROUP, "usec_per_attempt_cpu_total"

    require(raw["cpu_denominator"] == label, "wrong or unavailable CPU interval")
    user, system = scalar(raw, "cpu_user_seconds"), scalar(raw, "cpu_sys_seconds")
    total = user + system
    compare(raw, "cpu_total_seconds", total)
    cost = total * 1e6 / attempts
    compare(raw, per_attempt, cost)
    return dict(op="exec", concurrency=concurrency, n_per_worker=n, attempts=attempts,
                completed=completed, errors=errors, wall_seconds=wall, cpu_user_seconds=user,
                cpu_sys_seconds=system, cpu_total_seconds=total, cpu_us_per_attempt=cost,
                attempts_per_second=attempts / wall, completed_per_second=completed / wall)


def validate(raw, concurrency, n_per_worker=1500):
    """Return recomputed metrics. Raise ValueError on an incomplete or inconsistent result."""
    try:
        return _validate(raw, concurrency, n_per_worker)
    except OverflowError as error:
        raise ValueError("number outside the generator's numeric range") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stdout_file", type=Path)
    parser.add_argument("--concurrency", type=int, choices=(1, 2, 4, 8), required=True)
    parser.add_argument("--n-per-worker", type=int, default=1500)
    args = parser.parse_args()
    try:
        result = validate(args.stdout_file.read_bytes(), args.concurrency, args.n_per_worker)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
