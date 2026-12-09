#!/usr/bin/env python3
"""Verify the retained short kind orchestration records without a live cluster."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def data(path):
    return json.loads(path.read_text())


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    all_conditions = ("reference", "runtimeguard", "tetragon", "interrupted")
    parser.add_argument("--condition", choices=all_conditions,
                        help="replay only an explicitly selected condition from an archived run")
    args = parser.parse_args()
    overview = data(args.run/"status.json")
    require(overview["formal"] is False, "expected a short kind validation record")
    if args.condition is None:
        require(overview["status"] == "passed", "local trial did not pass")
    conditions = (args.condition,) if args.condition else all_conditions
    report = {"formal":False, "conditions":{}}
    for case in conditions:
        if case == "interrupted":
            report["conditions"][case] = replay_interruption(args.run/case)
            continue
        folder = args.run/case
        status = data(folder/"status.json")
        require(status["status"]=="passed", f"{case}: failed check")
        require(len(status["pods"])==2 and len({p["worker"] for p in status["pods"].values()})==1,
                f"{case}: two Pods on one worker are required")
        effects = rows(folder/"joined-attempts.jsonl")
        require(len(effects)==108, f"{case}: missing attempt records")
        seen = set()
        counts = Counter()
        raw_attempts = {}
        fixture_digest = hashlib.sha256(b"RuntimeGuard direct file validation\n").hexdigest()
        for name, info in status["pods"].items():
            pod = data(folder/(name+"-pod.json"))
            raw = rows(folder/(name+".jsonl"))
            require(pod["metadata"]["uid"] == info["pod_uid"] and pod["status"]["podIP"] == info["pod_ip"]
                    and pod["spec"]["nodeName"] == info["worker"], f"{case}: archived Pod identity differs")
            for phase, offset, width in (("stabilization", 0, 2), ("measurement", 2, 4)):
                summaries = [r for r in raw if r["type"] == "phase" and r["phase"] == phase]
                require(len(summaries) == 1, f"{case}: missing {name}/{phase} summary")
                recorded = summaries[0]
                origin = status["common_start_monotonic_ns"] + offset * 1_000_000_000
                skew = recorded["started_monotonic_ns"] - origin
                require(recorded["planned_start_monotonic_ns"] == origin and
                        recorded["planned_end_monotonic_ns"] == origin + width * 1_000_000_000 and
                        skew == info[phase]["start_skew_ns"] and abs(skew) <= 100_000_000,
                        f"{case}: inconsistent timing for {name}/{phase}")
            for attempt in (r for r in raw if r["type"] == "attempt"):
                key = (info["pod_uid"], attempt["phase"], attempt["batch_index"], attempt["operation_index"])
                require(key not in raw_attempts, f"{case}: duplicate raw attempt record")
                raw_attempts[key] = attempt
        independent = Counter(tuple(e["peer"]) for e in rows(folder/"listener.jsonl") if e["event"]=="accepted")
        for linked in effects:
            a = linked["attempt"]
            name, uid = linked["pod_name"], linked["pod_uid"]
            require(uid==status["pods"][name]["pod_uid"], f"{case}: attempt UID mismatch")
            key = (uid, a["phase"], a["batch_index"], a["operation_index"])
            require(key not in seen, f"{case}: duplicate attempt")
            seen.add(key)
            require(raw_attempts.get(key) == a and not a.get("error"), f"{case}: raw attempt differs or failed")
            require(a["start_monotonic_ns"]<=a["end_monotonic_ns"], f"{case}: reversed time")
            if a["class"]=="network":
                ip, port = a["local_tcp"].rsplit(":",1)
                require(ip == status["pods"][name]["pod_ip"] and independent[(ip,int(port))]==1,
                        f"{case}: missing independent TCP receipt")
            elif a["class"] == "exec":
                require(a.get("exit_code") == 0, f"{case}: child exit was unsuccessful")
            elif a["class"] == "file":
                require(a.get("read_sha256") == fixture_digest, f"{case}: file bytes differ")
            counts[(name, a["phase"], a["class"])] += 1
        require(seen == raw_attempts.keys(), f"{case}: some raw attempts are missing in the joins")
        for name in status["pods"]:
            for phase, per_class in (("measurement",12),("stabilization",6)):
                for cls in ("exec","file","network"):
                    require(counts[(name,phase,cls)]==per_class, f"{case}: missing {name}/{phase}/{cls}")
        summary = {"joined_attempts":len(seen), "independent_connections":sum(
            1 for o in effects if o["attempt"]["class"]=="network"),
            "max_abs_start_skew_ns":max(abs(p[phase]["start_skew_ns"]) for p in status["pods"].values()
                                        for phase in ("stabilization","measurement"))}

        if case=="runtimeguard":
            verified = rows(folder/"appraisal.jsonl")
            evidence = rows(folder/"evidence.jsonl")
            policy = rows(folder/"policy.jsonl")
            proof_links = []
            for name, info in status["pods"].items():
                uid, binding = info["pod_uid"], info["binding"]
                linked = [a for a in verified if a.get("pod_uid")==uid and a.get("status")=="appraised"
                          and a["verdict"].get("valid") is True]
                require(bool(linked), f"{case}: no valid signed appraisal for {uid}")
                for a in linked:
                    ev = evidence[a["evidence_line"]-1]["object"]
                    policy_obj = policy[a["matching_policy_line"]-1]["object"]
                    s = ev["status"]
                    require(s["cgroupID"] in binding["cgroup_ids"], f"{case}: proof cgroup not within applied set")
                    require(s["policyGeneration"]==binding["policy_generation"]==policy_obj["metadata"]["generation"],
                            f"{case}: proof and applied policy generation differ")
                    require(policy_obj["spec"]["binding"]["podUID"]==uid, f"{case}: mismatched policy binding")
                    proof_links.append({"pod":name, "pod_uid":uid, "decision":binding["decision"],
                                        "policy_generation":s["policyGeneration"],"cgroup":s["cgroupID"],
                                        "signed_sequence":s["evidenceSequence"],
                                        "payload_digest":s["signature"]["payloadDigest"],
                                        "evidence_journal_line":a["evidence_line"],
                                        "policy_journal_line":a["matching_policy_line"]})
            summary["valid_proof_links"] = proof_links
        if case=="tetragon":
            events = rows(folder/"tetragon-events.jsonl")
            actual = Counter()
            workload_execs = Counter()
            exec_targets = {row["attempt"]["target"] for row in effects if row["attempt"]["class"] == "exec"}
            main_containers = {
                name: data(folder/(name+"-pod.json"))["status"]["containerStatuses"][0]["containerID"]
                for name in status["pods"]
            }
            for event in events:
                process = event["process_exec"]["process"]
                pod = process["pod"]
                name = pod["name"]
                require(pod.get("uid")==status["pods"][name]["pod_uid"] and
                        pod.get("container",{}).get("id")==main_containers[name],
                        f"Tetragon event has a different Pod UID or container: {name}")
                actual[name] += 1
                if process.get("binary") in exec_targets:
                    workload_execs[name] += 1
            require(dict(actual)==status["observed_exec_events"], "Tetragon event counts disagree")
            summary["tetragon_exec_events"] = dict(actual)
            targeted = {name: workload_execs[name] for name in main_containers}
            if "observed_workload_exec_events" in status:
                require(targeted == status["observed_workload_exec_events"] and all(targeted.values()),
                        "missing Tetragon workload binary observations")
            summary["tetragon_workload_binary_events"] = targeted
        report["conditions"][case] = summary
    with args.out.open("x") as out:
        json.dump(report,out,indent=2)
        out.write("\n")


def replay_interruption(folder):
    status = data(folder/"status.json")
    require(status["status"]=="interrupted_before_measurement", "interrupted condition was marked successful")
    require(status["failure"]["reason"]=="ErrImageNeverPull", "missing recorded startup failure")
    normal_log = rows(folder/"interrupted-a.jsonl")
    require(any(r["type"]=="scheduled" for r in normal_log), "missing healthy Pod partial startup journal")
    require(not any(r["type"] in ("phase_started","phase","attempt") for r in normal_log),
            "interrupted trial performed timed operations")
    require(not (folder/"joined-attempts.jsonl").exists(), "interrupted condition emitted measurement joins")
    return {"status":status["status"],"partial_startup_retained":True,"measurements":0}


if __name__=="__main__":
    main()
