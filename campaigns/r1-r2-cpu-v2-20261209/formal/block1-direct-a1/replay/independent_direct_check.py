#!/usr/bin/env python3
"""Independent inventory of completed direct conditions; compare with the replay tables."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path


def load(path):
    return json.loads(path.read_text())


def rows(path):
    return [json.loads(row) for row in path.read_text().splitlines()]


def read_command(path):
    data = load(path)
    if data["exit_code"] != 0:
        raise ValueError(f"{path.name}: observation command failed")
    return data["stdout"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def count_arm(directory, trial, tool, check_proofs=True):
    fixtures = load(directory/"mixed-role-workloads.json")
    required = {(role,"runtimeguard-worker-"+worker) for role in "ab" for worker in "ab"}
    require({(f["role"],f["worker"]) for f in fixtures} == required and len(fixtures)==4,
            "Incomplete worker and role matrix")
    observations = []
    observed_markers = {}
    accept_counts = {}
    peers_complete = {}
    for kind in ("allow","deny"):
        journal = [json.loads(line) for line in read_command(directory/f"listener-{kind}-final.json").splitlines()]
        expected_endpoint = ["10.44.1.30",32190 if kind=="allow" else 32191]
        require(journal[0]["event"]=="listening" and journal[0]["local"]==expected_endpoint,"Listener address changed")
        accepted_peers = Counter(tuple(e["peer"]) for e in journal if e["event"]=="accepted")
        marker_peers = Counter(tuple(e["peer"]) for e in journal if e["event"]=="marker_received")
        observed_markers[kind] = Counter(e["observation_id"] for e in journal if e["event"]=="marker_received")
        peers_complete[kind] = accepted_peers == marker_peers
        accept_counts[kind] = sum(accepted_peers.values())
    for f in fixtures:
        name, role = f["name"], f["role"]
        pod = json.loads(read_command(directory/f"{name}-pod.json"))
        require(pod["metadata"]["uid"]==f["uid"] and pod["spec"]["nodeName"]==f["worker"],"Pod identity mismatch")
        require(int(read_command(directory/f"{name}-host-cgroup.json"))==f["cgroup_id"],"Leaf cgroup mismatch")
        for phase in ("before","after"):
            prefix = f"{name}-{phase}"
            probes = json.loads(read_command(directory/f"{prefix}-attempts.json"))
            require(Counter((r["op"],r["condition"]) for r in probes) == Counter(
                (op,target) for op in ("exec","file","network") for target in ("allow","deny")), "Incomplete probe rows")
            for r in probes:
                target = r["condition"] if role=="a" else {"allow":"deny","deny":"allow"}[r["condition"]]
                permit = phase=="before" or r["condition"]=="allow"
                op = r["op"]
                correct = r["success"] == permit and r["errno_is_eperm"] != permit
                if op=="network":
                    marker = f"{pod['metadata']['namespace']}-{prefix}-{r['condition']}-1"
                    n = observed_markers[target][marker]
                    observed = n>0
                    correct &= (r["observation_id"]==marker and n==int(permit)
                                and r["target"] == "10.44.1.30:"+str(32190 if target=="allow" else 32191)
                                and not r.get("observation_write_error"))
                elif op=="file":
                    payload = read_command(directory/f"{prefix}-file-{target}.json")
                    rc = int(read_command(directory/f"{prefix}-read-exit-{target}.json"))
                    error = read_command(directory/f"{prefix}-read-stderr-{target}.json")
                    observed = bool(payload)
                    path = f"/validation/mixed-{target}.txt"
                    correct &= (r["target"]==path and rc==0 and not error and payload==f"RuntimeGuard direct mixed fixture {target}\n"
                                if permit else r["target"]==path and rc!=0 and not payload and path in error and "Operation not permitted" in error)
                else:
                    payload = read_command(directory/f"{prefix}-exec-{target}.json")
                    observed = bool(payload)
                    correct &= (r["target"]==f"/tmp/pilot-exec-{target}" and r["execution_started"]==permit
                                and payload==(f"started-{target}\n" if permit else "")
                                and r.get("exit_code")==((0 if target=="allow" else 1) if permit else None))
                observations.append((trial,tool,phase,f["worker"],role,op,str(permit),f["uid"],r["started_utc"],
                                     bool(r["success"]),observed,bool(correct)))
    proof = None
    if tool=="runtimeguard" and check_proofs:
        verdicts = [x for x in rows(directory/"transition-verifier.jsonl") if x.get("status")=="appraised"]
        evidence = rows(directory/"transition-evidence-watch.jsonl")
        fx = {f["uid"]:f for f in fixtures}
        covered = set()
        bound = 0
        for v in verdicts:
            f = fx[v["pod_uid"]]
            signed = evidence[v["evidence_line"]-1]["object"]["status"]
            policy = json.loads(read_command(directory/(f["name"]+"-applied-policy.json")))
            require(signed["podUID"]==f["uid"] and signed["signature"]["payloadDigest"]==v["payload_digest"],
                    "Receipt digest or UID differs from live verdict")
            valid = v["verdict"]["valid"]
            bound_to_policy = (str(signed["cgroupID"]) in list(map(str,policy["status"]["appliedCgroupIDs"]))
                               and signed["decisionID"]==policy["spec"]["binding"]["decisionID"]
                               and signed["policyGeneration"]==policy["metadata"]["generation"])
            if valid:
                covered.add(f["uid"])
            bound += int(bound_to_policy and valid)
        proof = dict(live_appraisals=len(verdicts), live_valid=sum(v["verdict"]["valid"] for v in verdicts),
                     live_valid_and_bound=bound, distinct_uids_with_live_valid_verdict=len(covered),
                     conformance_counts=dict(Counter(v["conformance"] for v in verdicts)))
    counts = dict(observed=len(observations), syscall_success=sum(r[-3] for r in observations),
                  effect_present=sum(r[-2] for r in observations), matched=sum(r[-1] for r in observations))
    return observations, {f["uid"] for f in fixtures}, dict(counts=counts,tcp_accepts=accept_counts,
         accept_to_marker_peers_reconciled=peers_complete, live_verdict_inventory=proof)


def audit(raw, analysis, output):
    release = load(raw/"direct-release.json")
    expected = list(range(1,11))
    require(release["scheduled_pairs"]==expected, "Audit expects the complete ten-pair schedule")
    checks = {}; raw_rows = []; uids = set()
    for i in expected:
        trial = f"trial-{i:02d}"
        for tool in ("tetragon","runtimeguard"):
            directory=raw/trial/tool
            status_file=directory/"condition.json"
            if not status_file.exists() or load(status_file)["status"]!="observed":
                continue
            observed, arm_uids, info = count_arm(directory,trial,tool)
            require(len(arm_uids)==4 and not uids.intersection(arm_uids),f"{trial}/{tool}: missing or repeated Pod UID")
            checks[f"{trial}/{tool}"] = info
            uids.update(arm_uids)
            raw_rows.extend(observed)
    pairs=sum(all(f"trial-{i:02d}/{t}" in checks for t in ("tetragon","runtimeguard")) for i in expected)
    result=dict(frozen_commit=release["frozen_commit"],closed_pairs=pairs,closed_arms=len(checks),
                distinct_fixture_uids=len(uids),observations=len(raw_rows),conditions=checks)
    if analysis:
        summary=load(analysis/"summary.json")
        require(summary["frozen_commit"]==release["frozen_commit"],"Analysis and raw release differ")
        tab={}
        def truth(value):
            return {"True":True,"False":False}[value]
        with (analysis/"attempts.csv").open() as stream:
            for r in csv.DictReader(stream):
                key=tuple(r[k] for k in ("trial","tool","phase","worker","role","operation","expected_permit","pod_uid","started_utc"))
                require(key not in tab,"Duplicate extracted attempt")
                tab[key] = (truth(r['syscall_success']),truth(r['effect_observed']),truth(r['matched']))
        require(len(tab)==len(raw_rows) and all(tab.get(row[:-3])==row[-3:] for row in raw_rows),
                "Individual raw attempts differ from analysis")
        agg=defaultdict(Counter)
        for row in raw_rows:
            cell=agg[row[:7]]
            for key, value in zip(("observed","syscall_success","effect_present","matched"),(1,*row[-3:])):
                cell[key]+=int(value)
        with (analysis/"outcomes.csv").open() as stream:
            for r in csv.DictReader(stream):
                key=tuple(r[k] for k in ("trial","tool","phase","worker","role","operation","expected_permit"))
                require(key in agg, "Missing or duplicate raw cell")
                control=agg.pop(key)
                require(all(int(r[k])==n for k,n in control.items()),f"{key}: aggregate differs")
        require(not agg,"Outcome table missing raw cells")
        receipts=list(csv.DictReader((analysis/"receipts.csv").open())) if (analysis/"receipts.csv").exists() else []
        for arm,check in checks.items():
            crypto=check["live_verdict_inventory"]
            if crypto:
                group=[r for r in receipts if r["trial"]==arm.split('/')[0]]
                require((len(group)==crypto["live_appraisals"] and sum(truth(r["valid"]) for r in group)==crypto["live_valid"]
                         and sum(truth(r["valid"]) and truth(r["binding_matches"]) for r in group)==crypto["live_valid_and_bound"]
                         and len({r["pod_uid"] for r in group if truth(r["valid"])})==crypto["distinct_uids_with_live_valid_verdict"]
                         and Counter(r["conformance"] for r in group)==crypto["conformance_counts"]),
                        f"{arm}: archived and replayed verdict inventories differ")
        result["compared_with_replay_tables"]=True
        result["replay_pairs_functionally_interpretable"]=summary["paired_functional_complete"]
        result["replay_pairs_with_function_and_complete_proofs"]=summary["pairs_with_complete_function_and_proofs"]
    with output.open("x") as stream:
        json.dump(result,stream,indent=2)
        stream.write("\n")
    print(f"{pairs}/10 closed pairs; {len(checks)} closed arms; {len(uids)} fresh Pod UIDs; {len(raw_rows)} direct attempts.")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--record",required=True,type=Path,help="Raw qualification directory with direct-release.json")
    p.add_argument("--analysis",type=Path,help="Primary analyzer output for a completed run")
    p.add_argument("--out",required=True,type=Path,help="New output JSON")
    a=p.parse_args()
    audit(a.record,a.analysis,a.out)
