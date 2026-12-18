"""Replay the two historical F4 archives locally and check the published projection."""
import argparse
import csv
from hashlib import sha1
import io
import json
import math
import os
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
TABLE = HERE / "historical.csv"
TAG = "refs/tags/v1.0.0"
COMMIT = "bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4"
RAW = "artifacts/experiments/performance/raw"
SOURCES = {
    "ON": ("f4-rate-curve.jsonl", "863cb4d870526ad1d730acfc39be45a1ac5c2c60"),
    "OFF": ("f4-rate-curve-off.jsonl", "b165d197ce0b1baaf05f28ad9be5801c2bd00252"),
}
COUNTERS = ("drop_count", "events_dropped_since_last_evidence", "incorporated_count")
CELLS = {(mode, c, rep) for mode in SOURCES for c in (1, 2, 4, 8) for rep in (1, 2, 3)}


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=HERE,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
    )


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_archive():
    commit = git("rev-parse", "--verify", TAG + "^{commit}").decode().strip()
    require(commit == COMMIT, "unexpected v1.0.0 commit")
    records = []
    for mode, (name, blob) in SOURCES.items():
        data = git("cat-file", "blob", f"{COMMIT}:{RAW}/{name}")
        # Include the object header in the Git blob identifier.
        oid = sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        require(oid == blob, f"unexpected blob for {name}")
        for line, raw in enumerate(data.splitlines(), start=1):
            records.append((mode, line, json.loads(raw)))
    return records


def reconstruct(records):
    rows, seen, ids = [], set(), set()
    for mode, line, trial in records:
        name, blob = SOURCES[mode]
        run = trial["run_id"]
        c, rep = trial["concurrency"], trial["rep"]
        key = mode, c, rep
        require(key in CELLS and key not in seen and run not in ids, f"invalid or duplicate trial {run}")
        seen.add(key)
        ids.add(run)
        # Only the later OFF sweep has a condition key.
        require(trial.get("condition") == (None if mode == "ON" else "off"),
                f"condition mismatch in {run}")
        require(trial["op"] == "exec" and trial["n_per_worker"] == 1500
                and trial["outcome"] == "success", f"unexpected workload in {run}")
        attempts = c * trial["n_per_worker"]
        completed, errors = trial["total_ops"], trial["total_errors"]
        require(completed >= 0 and errors >= 0 and completed + errors == attempts,
                f"inconsistent counts in {run}")
        seconds, rate = trial["wall_seconds"], trial["agg_ops_per_second"]
        require(math.isfinite(seconds) and seconds > 0 and rate == completed / seconds,
                f"inconsistent throughput in {run}")
        for counter in COUNTERS:
            require((counter in trial) == (mode == "ON"), f"unexpected counter schema in {run}")
        cpu = trial["cpu_total_seconds"]
        require(math.isfinite(cpu) and cpu > 0, f"missing archived CPU observation in {run}")
        rows.append(dict(
            observation=mode, concurrency=c, repetition=rep, run_id=run,
            op=trial["op"], outcome=trial["outcome"], attempts_per_worker=trial["n_per_worker"],
            attempts=attempts, completed=completed, errors=errors, wall_seconds=seconds,
            throughput_ops_per_s=rate,
            cpu_status="historical_single_worker" if c == 1 else "excluded_overlapping_intervals",
            historical_cpu_seconds=cpu if c == 1 else "",
            **{counter: trial.get(counter, "") for counter in COUNTERS},
            recorded_git_commit=trial["git_commit"], source_file=f"{RAW}/{name}",
            source_line=line, source_blob=blob,
        ))
    require(seen == CELLS, f"missing trials {sorted(CELLS - seen)}")
    return rows


def render(rows):
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate historical.csv")
    args = parser.parse_args()
    rows = reconstruct(read_archive())
    text = render(rows)
    if args.write:
        TABLE.write_bytes(text.encode("utf-8"))
    require(TABLE.read_text(encoding="utf-8") == text, "historical.csv differs from the tagged archive")
    print(f"{len(rows)} throughputs verified, {sum(r['completed'] for r in rows)} completions, "
          f"{sum(r['errors'] for r in rows)} errors, "
          f"{sum(r['historical_cpu_seconds'] == '' for r in rows)} CPU exclusions")


if __name__ == "__main__":
    main()
