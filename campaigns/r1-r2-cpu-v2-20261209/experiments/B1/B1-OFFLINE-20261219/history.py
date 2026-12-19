"""Reconcile the archived B1 counts and a separate local wrapper trace.

The reader only consumes bytes supplied by the caller. The two sources have
different denominators and never contribute to a new experimental slot.
"""
import csv
import io
import json
import re
from decimal import Decimal


_HISTORY = "artifacts/experiments/observation-completeness"
_LOCAL = "campaigns/r1-r2-cpu-v2-20261209/local/b1-wrapper-trace-20261210"
INPUTS = (
    f"{_HISTORY}/raw/b1-event-loss.jsonl",
    f"{_HISTORY}/processed/b1-event-loss-summary.csv",
    f"{_LOCAL}/local-wrapper-trace.log",
    f"{_LOCAL}/local-wrapper-workload.log",
    f"{_LOCAL}/trace-validation.json",
    f"{_LOCAL}/busybox-version.txt",
)


def _check(condition, detail):
    if not condition:
        raise ValueError(detail)


def _history(raw, table):
    runs = [json.loads(line) for line in raw.splitlines()]
    published = list(csv.DictReader(io.StringIO(table.decode("utf-8-sig"), newline="")))
    rates = [100, 1000, 5000, 10000]
    _check(sorted(row["rate_per_sec"] for row in runs) == rates, "historical rate roster")
    _check(len({row["run_id"] for row in runs}) == len(runs), "repeated historical run")
    _check(sorted(int(row["rate_per_sec"]) for row in published) == rates, "summary rates")
    index = {int(row["rate_per_sec"]): row for row in published}
    out = []
    for line, row in enumerate(runs, 1):
        rate = row["rate_per_sec"]
        attempts, observed = row["attempted"], row["observed_in_evidence"]
        _check(type(attempts) is int and attempts > 0 and type(observed) is int and observed >= 0
               and row["duration_seconds"] == 10, "historical denominator")
        # Preserve the signed quantity in the archived loss_rate column.
        # It is a count difference per attempt, not a measured drop fraction.
        gap = attempts - observed
        _check(gap == row["gap"] and row["loss_rate"] == gap / attempts, "historical gap")
        _check(row["node_drop_count_before"] == 0 and row["node_drop_count_after"] is None
               and row["node_drop_delta"] is None, "historical counter availability")
        expected = {key: str(row[key]) for key in
                    ("rate_per_sec", "duration_seconds", "attempted", "observed_in_evidence",
                     "gap", "loss_rate", "outcome")}
        expected["node_drop_count_after"] = ""
        _check(index[rate] == expected, f"source and table disagree at {rate}")
        out.append(dict(raw_line=line, run_id=row["run_id"], git_commit=row["git_commit"],
                        end_wall=row["end_wall"], rate_per_sec=rate,
                        duration_seconds=row["duration_seconds"], attempted=attempts,
                        observed_in_evidence=observed, excess_observed_minus_attempted=-gap,
                        archived_gap=gap, archived_loss_rate=row["loss_rate"],
                        node_drop_count_before=row["node_drop_count_before"],
                        node_drop_count_after=row["node_drop_count_after"],
                        node_drop_delta=row["node_drop_delta"], drop_fraction_evaluable=False,
                        archived_outcome=row["outcome"]))
    return out


_GENERATOR = "/wrapper-fixture/rate-gen"
_TARGET = "/wrapper-fixture/fixture.txt"
_WORKLOAD = re.compile(
    r"RATE_GEN_RESULT attempted=(\d+) failed=(\d+) target_rate=(\d+) duration_seconds=(\d+)"
)
_OPEN = re.compile(
    r'(?P<call>open|openat|openat2)\((?:[^,]+, )?"(?P<path>[^"]+)", .+\)\s+= '
    r'(?P<ret>-?\d+)(?: (?P<errno>[A-Z0-9_]+) \(.+\))?'
)


def _local(trace, workload, metadata, version):
    record = json.loads(metadata)
    _check(record["formal"] is False and record["historical_offset_explained"] is False,
           "local scope")
    _check(record["busybox"] == version.decode().strip(), "local BusyBox version")
    sample = _WORKLOAD.fullmatch(workload.decode().strip())
    _check(sample is not None, "local workload")
    attempted, failed, rate, duration = map(int, sample.groups())
    _check((rate, duration) == (100, 1), "local condition")
    generator_tid = None
    opens = []
    first_target = None
    for line_no, line in enumerate(trace.decode().splitlines(), 1):
        tid, stamp, body = line.split(maxsplit=2)
        if body.startswith("--- "):
            continue
        if body.startswith("execve("):
            if body.startswith(f'execve("{_GENERATOR}",'):
                _check(generator_tid is None and body.endswith(" = 0"), "generator launch")
                generator_tid = int(tid)
            continue
        event = _OPEN.fullmatch(body)
        _check(event is not None, f"unparsed local trace line {line_no}")
        target = event["path"] == _TARGET
        if target and first_target is None:
            first_target = Decimal(stamp)
        result = int(event["ret"])
        _check((result < 0) == bool(event["errno"]), "local return value")
        opens.append(dict(line=line_no, tid=int(tid), timestamp_s=stamp, syscall=event["call"],
                          path=event["path"], target=target, result=result, success=result >= 0,
                          errno=event["errno"] or ""))
    _check(generator_tid is not None and first_target is not None, "trace coverage")
    for event in opens:
        event["generator_exec_tid"] = event["tid"] == generator_tid
        event["before_first_target"] = Decimal(event["timestamp_s"]) < first_target
    target = [e for e in opens if e["target"]]
    other = [e for e in opens if not e["target"]]
    successes = sum(e["success"] for e in target)
    off_successes = sum(e["success"] for e in other)
    _check(attempted == len(target) == record["target_opens_reported"] == record["target_opens_traced"]
           and failed == len(target) - successes, "local target count")
    _check(len(other) == record["off_target_open_attempts"] and
           off_successes == record["off_target_successful_opens"], "local off-target count")
    summary = dict(kernel=record["kernel"], busybox=record["busybox"], target_rate=rate,
                   duration_seconds=duration, target_attempts=attempted,
                   target_successes=successes, target_failures=failed, off_target_attempts=len(other),
                   off_target_successes=off_successes, off_target_failures=len(other)-off_successes,
                   off_target_before_first_target=sum(e["before_first_target"] for e in other),
                   off_target_on_generator_exec_tid=sum(e["generator_exec_tid"] for e in other),
                   historical_offset_explained=record["historical_offset_explained"],
                   formal=record["formal"])
    return summary, opens


def analyze(get):
    """Return separate table rows for the four historical runs and WSL diagnostic."""
    raw, table, trace, workload, metadata, version = (get(name) for name in INPUTS)
    historical = _history(raw, table)
    summary, opens = _local(trace, workload, metadata, version)
    return {"historical_runs": historical, "local_summary": [summary], "local_opens": opens}
