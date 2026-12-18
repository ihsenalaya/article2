"""Reproduce the historical E1 and E4 observations for R2.12 from local Git objects."""
import argparse
import csv
import io
import json
import math
import os
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
TABLE = HERE / "baseline.csv"
TAG = "refs/tags/v1.0.0"
COMMIT = "bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4"
RAW = f"{COMMIT}:artifacts/experiments/scale/raw"


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=HERE,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def raw(name):
    return git("cat-file", "blob", f"{RAW}/{name}")


def generator(trial, index):
    run, n = index["run_id"], index["n"]
    require((trial["run_id"], trial["n"], trial["concurrency"]) == (run, n, n),
            f"{run} generator mismatch")
    records = trial["records"]
    require(len(records) == n and {r["index"] for r in records} == set(range(n)),
            f"{run} incomplete or duplicate generator records")
    active, failures, timeouts, scheduled, late = [], 0, 0, 0, []
    for r in records:
        require(r["name"] == f"scale-{run}-{r['index']}", f"{run} name mismatch")
        scheduled += "t_pod_scheduled_unix" in r
        outcome = r["outcome"]
        if outcome == "converged":
            delay = r["t_enforcement_ready_unix"] - r["t_submit_unix"]
            require(delay >= 0 and math.isclose(delay, r["submit_to_ready_seconds"]),
                    f"{run} inconsistent policy activation time")
            active.append(delay)
        elif outcome == "failed: pod never scheduled":
            require("t_decision_applied_unix" not in r and "t_enforcement_ready_unix" not in r,
                    f"{run} contradictory scheduling failure")
            failures += 1
            if "t_pod_scheduled_unix" in r:
                late.append(r["t_pod_scheduled_unix"] - r["t_submit_unix"])
        elif outcome == "timed_out":
            timeouts += 1
        else:
            raise ValueError(f"{run} unexpected outcome {outcome}")
    require(len(active) == index["n_converged"] and index["outcome"] == "success",
            f"{run} inconsistent convergence count")
    mean = sum(active) / len(active)
    if run.startswith("e1-"):
        require((failures, timeouts) == (index["n_failed"], index["n_timed_out"]),
                f"{run} inconsistent failure counts")
        for key, value in [("mean", mean), ("min", min(active)), ("max", max(active))]:
            require(math.isclose(value, index[f"ready_time_{key}"]), f"{run} delay {key}")
    return dict(run_id=run, requested=n, assigned=scheduled, active_policy=len(active),
                failed_before_decision=failures, timed_out=timeouts,
                failed_with_assignment=len(late),
                failed_assignment_min_s=f"{min(late):.6f}" if late else "",
                failed_assignment_max_s=f"{max(late):.6f}" if late else "",
                activation_mean_s=f"{mean:.6f}", simultaneous_containers="unknown")


def evidence(trial, snapshot, index):
    run = trial["run_id"]
    expected = {r["name"] for r in trial["records"]}
    selected = [o for o in snapshot["items"]
                if o["metadata"]["name"].startswith(f"scale-{run}-")]
    require(len(selected) == len(expected) == index["n_evidence_objects"]
            and {o["metadata"]["name"] for o in selected} == expected,
            f"{run} inconsistent evidence names or count")
    statuses, uids, events = [], set(), []
    for item in selected:
        name, status = item["metadata"]["name"], item["status"]
        require(item["spec"]["targetRef"] == {"namespace": "workloads", "name": name}
                and status["decisionID"] == f"workloads/{name}", f"{run} target mismatch")
        require(status["podUID"] and status["podUID"] not in uids, f"{run} invalid Pod UID")
        uids.add(status["podUID"])
        require(status["evidenceMode"] == "simulated"
                and status["signature"]["algorithm"] == "ed25519"
                and status["signature"]["signature"], f"{run} signature metadata")
        counts = status["behavior"].values()
        require(all(type(c) is int and c >= 0 for c in counts), f"{run} invalid count")
        events.append(sum(counts))
        statuses.append(status)
    require(sum(events) == index["user_space_received_and_incorporated_count"],
            f"{run} inconsistent behavior counts")
    result = dict(reports=len(selected), distinct_pod_uids=len(uids),
                  reports_with_events=sum(c > 0 for c in events), events=sum(events))
    for key in ("dropCount", "eventsDroppedSinceLastEvidence"):
        reads = [s[key] for s in statuses if key in s]
        require(all(type(c) is int and c >= 0 for c in reads), f"{run} invalid {key}")
        result[f"reports_with_{key}"] = len(reads)
    return result


def reproduce():
    require(git("rev-parse", "--verify", TAG + "^{commit}").decode().strip() == COMMIT,
            f"{TAG} no longer points to {COMMIT}")
    rows = []
    for experiment, filename, levels in [
        ("e1", "e1-steady-state.jsonl", (1, 10, 50, 100)),
        ("e4", "e4-event-integrity.jsonl", (100,)),
    ]:
        index = [json.loads(line) for line in raw(filename).splitlines()]
        expected = [(n, rep) for n in levels for rep in (1, 2, 3)]
        require([(row["n"], row["rep"]) for row in index] == expected, filename)
        for row in index:
            run = row["run_id"]
            require(run.startswith(experiment + "-"), f"{run} wrong experiment")
            trial = json.loads(raw(run + ".json"))
            summary = generator(trial, row)
            if experiment == "e4":
                snapshot = json.loads(raw(run + ".evidence.json"))
                summary.update(evidence(trial, snapshot, row))
            rows.append(summary)
    return rows


def render(rows):
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=list(rows[-1]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate baseline.csv")
    args = parser.parse_args()
    output = render(reproduce())
    if args.write:
        TABLE.write_bytes(output.encode("utf-8"))
    elif TABLE.read_text(encoding="utf-8") != output:
        raise SystemExit("baseline.csv differs from the tagged observations")
    print("Reproduced 12 historical E1 runs and 3 historical E4 runs.")
