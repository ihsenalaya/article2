#!/usr/bin/env python3
"""Read archived observations without modifying them. No new measurements."""
import csv
import hashlib
import json
from pathlib import Path
import statistics
import subprocess

CAMPAIGN = Path(__file__).resolve().parents[1]
ROOT = CAMPAIGN.parents[1]
OUT = CAMPAIGN / "historical"
BASELINE = "bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4"
sources = {}


def read(relative):
    p = ROOT / relative
    b = p.read_bytes()
    archived = subprocess.check_output(["git", "show", f"{BASELINE}:{relative}"], cwd=ROOT)
    if b != archived:
        raise ValueError(f"archived input has changed: {relative}")
    sources[relative] = dict(sha256=hashlib.sha256(b).hexdigest(), bytes=len(b))
    return b.decode()


def rows(relative):
    return [json.loads(x) for x in read(relative).splitlines() if x.strip()]


def write_csv(name, records):
    with (OUT/name).open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(records[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(records)


def percentile(v, q):
    v = sorted(v)
    pos = (len(v)-1)*q
    lo = int(pos)
    hi = min(lo+1, len(v)-1)
    return v[lo]+(v[hi]-v[lo])*(pos-lo)


def main():
    OUT.mkdir(exist_ok=True)
    a3 = rows("artifacts/experiments/closure/raw/a3-concurrency.jsonl")
    result, missing = [], []
    for c in (1, 10, 50):
        group = [r for r in a3 if r["condition"] == f"a3-concurrency-{c}"]
        valid = [r for r in group if r["outcome"] == "success" and r["delta_pr_ns"] is not None]
        values = [r["delta_pr_ns"]/1e6 for r in valid]
        result.append(dict(concurrency=c, n_total=len(group), n_with_delta_pr=len(values),
                           n_without_delta_pr=len(group)-len(values), median_ms=statistics.median(values),
                           p95_ms=percentile(values, .95), min_ms=min(values), max_ms=max(values)))
        for r in group:
            if r not in valid:
                missing.append(dict(run_id=r["run_id"], recorded_reason=r["reason"],
                                    launcher_record_present=r.get("launcher") is not None,
                                    interpretation="missing launcher record; actual release not established by this row"))
    write_csv("a3-summary.csv", result)
    write_csv("a3-missing-launcher-records.csv", missing)
    write_csv("a3-observations.csv", [dict(raw_file="artifacts/experiments/closure/raw/a3-concurrency.jsonl",
        raw_line=i+1, run_id=r["run_id"], condition=r["condition"], outcome=r["outcome"],
        delta_pr_ms=None if r.get("delta_pr_ns") is None else r["delta_pr_ns"]/1e6,
        delta_rc_ms=None if r.get("delta_rc_ns") is None else r["delta_rc_ns"]/1e6) for i, r in enumerate(a3)])
    read("artifacts/experiments/closure/exclusions.md")
    e4 = []
    for r in rows("artifacts/experiments/scale/raw/e4-event-integrity.jsonl"):
        stem = "artifacts/experiments/scale/raw/" + r["run_id"]
        gen = json.loads(read(stem+".json"))
        ev = json.loads(read(stem+".evidence.json"))
        items = [i for i in ev["items"] if i["metadata"]["name"].startswith("scale-"+r["run_id"]+"-")]
        activity = [sum(i.get("status", {}).get("behavior", {}).values()) for i in items]
        converged = sum(x["outcome"] == "converged" for x in gen["records"])
        if converged != r["n_converged"] or len(items) != r["n_evidence_objects"]:
            raise ValueError("E4 summary differs from raw data")
        if sum(activity) != r["user_space_received_and_incorporated_count"]:
            raise ValueError("E4 activity differs from summary")
        e4.append(dict(run_id=r["run_id"], n_records=len(gen["records"]), n_converged=converged,
                       n_evidence=len(items), n_evidence_with_nonzero_behavior=sum(x>0 for x in activity),
                       behavior_events=sum(activity), sustained_workloads_demonstrated="not measured"))
    write_csv("e4-activity.csv", e4)
    e1 = rows("artifacts/experiments/scale/raw/e1-steady-state.jsonl")
    write_csv("e1-n100.csv", [{k:r[k] for k in ("run_id", "n", "n_converged", "n_failed", "n_timed_out")} for r in e1 if r["n"] == 100])
    d1 = rows("artifacts/experiments/pod-recreation/raw/d1-pod-recreation.jsonl")
    denv = json.loads(read("artifacts/experiments/pod-recreation/environment.json"))
    write_csv("d1-summary.csv", [dict(n=len(d1), n_uid_changed=sum(r["uid_changed"] for r in d1),
              n_no_rebind=sum(r["policy_did_not_bind_to_b"] for r in d1), mode=denv["enforcement_mode"],
              new_cgroup_blocking_demonstrated="no")])
    watch = rows("artifacts/experiments/revocation/raw/c2-watch-vs-poll.jsonl")
    watch_out = []
    for condition in ("poll-only", "watch-enabled"):
        g = [r for r in watch if r["condition"] == condition]
        v = [r["delta_detect_seconds"] for r in g if r["delta_detect_seconds"] is not None]
        watch_out.append(dict(condition=condition, n=len(g), n_measured=len(v), poll_interval=g[0]["poll_interval"],
                              mean_seconds=statistics.mean(v), sd_seconds=statistics.stdev(v),
                              n_watch_detections=sum(r["detected_via"] == "watch" for r in g)))
    write_csv("watch-summary.csv", watch_out)
    f4 = []
    for mode, name in (("tracked", "f4-rate-curve.jsonl"), ("untracked", "f4-rate-curve-off.jsonl")):
        relative = "artifacts/experiments/performance/raw/" + name
        for r in rows(relative):
            concurrency = r.get("concurrency")
            f4.append(dict(raw_file=relative, run_id=r.get("run_id"), mode=mode,
                concurrency=concurrency, outcome=r.get("outcome"),
                archived_cpu_seconds=r.get("cpu_total_seconds"), completed_operations=r.get("total_ops"),
                archived_throughput_ops_per_s=r.get("agg_ops_per_second"),
                cpu_interpretation="overlapping process-wide windows; cannot reconstruct corrected CPU"
                    if concurrency is not None and concurrency > 1 else "single worker; retain archive scope"))
    write_csv("f4-cpu-provenance.csv", f4)
    wenv = json.loads(read("artifacts/experiments/revocation/environment.json"))
    read("artifacts/experiments/revocation/scripts/run-c2.sh")
    read("artifacts/experiments/revocation/scripts/lib.sh")
    g2file = "artifacts/experiments/bpf-lsm-20260815-phased/raw/phase4-attempt7-network-complete-pass.log"
    g2log = read(g2file)
    decoder = json.JSONDecoder()
    candidates = []
    for offset, char in enumerate(g2log):
        if char != "[":
            continue
        try:
            value, _ = decoder.raw_decode(g2log[offset:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, list) and value and isinstance(value[0], dict) and "op" in value[0]:
            candidates.append(value)
    if len(candidates) != 1:
        raise ValueError("expected exactly one final G2 result array")
    probes = candidates[0]
    g2 = []
    for op in ("exec", "file", "network"):
        for condition in ("allow", "deny"):
            g = [r for r in probes if r["op"] == op and r["condition"] == condition]
            g2.append(dict(operation=op, condition=condition, n_attempts=len(g),
                           local_success=sum(r["success"] for r in g), eperm=sum(r["errno_is_eperm"] for r in g),
                           side_effect_field_true=sum(r["side_effect_observed"] for r in g),
                           independent_pod_lifecycles=1,
                           effect_limitation="archived field inferred locally; not independent effect observation"))
    write_csv("g2-final-attempt.csv", g2)
    read("artifacts/experiments/bpf-lsm-20260815-phased/summary.md")
    # The runner is being corrected in this revision. Interpret historical
    # side_effect_observed using its archived source, never the new source.
    runner_path = "operator/cmd/g1-runner/main.go"
    archived_runner = subprocess.check_output(["git", "show", f"{BASELINE}:{runner_path}"], cwd=ROOT)
    sources[runner_path] = dict(sha256=hashlib.sha256(archived_runner).hexdigest(), bytes=len(archived_runner),
                                source="baseline git object; current working source is not an input")
    (OUT/"watch-provenance.json").write_text(json.dumps(dict(environment=wenv,
        retained_script_semantics="client.WithWatch, RuntimeSecurityPolicy DELETE events; 10s polling; 15s wait per revocation; timestamps from orchestration and agent log",
        exact_historical_binary_source="not independently reconstructed; archive records uncommitted changes at build time",
        clock_uncertainty="not measured in historical records",
        warning="Current source is not proof of the exact historical binary. These are detection intervals, not end-to-end first-denial or verification intervals."), indent=2)+"\n")
    (OUT/"input-manifest.json").write_text(json.dumps(dict(baseline=BASELINE, files=sources), indent=2)+"\n")
    print(json.dumps(dict(a3=result, e4=e4, watch=watch_out, g2=g2), indent=2))


if __name__ == "__main__":
    main()
