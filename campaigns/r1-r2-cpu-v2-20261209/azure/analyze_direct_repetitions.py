#!/usr/bin/env python3
"""Replay ten amended Block 1 pairs from their raw observations."""
import argparse
from collections import Counter
import csv
import hashlib
import re
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from replay_mixed_roles import command, replay as replay_effects
from qualify_mixed_roles import POD_LABEL, ROLES
from verify_direct_ops import PORTS, PILOT_IP
from replay_tetragon_fixture_attribution import epoch_ns

CAMP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CAMP / "scripts"))
from replay_receipt_journal import replay as replay_receipts
from appraise_evidence import read_journal

TOOLS = ("tetragon", "runtimeguard")
PHASES = ("before", "after")
ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError)


def load(path):
    return json.loads(path.read_text())


def put_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, allow_nan=False) + "\n")


def put_csv(path, rows):
    if rows:
        with path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


def identities(raw, tool):
    fixtures = load(raw / "mixed-role-workloads.json")
    for f in fixtures:
        name, role = f["name"], f["role"]
        pod = json.loads(command(raw, f"{name}-pod"))
        meta = pod["metadata"]
        container, = [c for c in pod["status"]["containerStatuses"] if c["name"] == "fixture"]
        leaf = int(command(raw, f"{name}-host-cgroup"))
        if (f["uid"] != meta["uid"] or pod["spec"]["nodeName"] != f["worker"]
                or leaf != f["cgroup_id"] or container["imageID"] != f["image_id"]
                or meta["labels"][POD_LABEL] != role):
            raise ValueError(f"{name}: fixture identity disagrees with Pod or worker observation")
        f.update(namespace=meta["namespace"], policy_generation=None, decision_id=None, applied=[])
        if tool == "runtimeguard":
            policy = json.loads(command(raw, f"{name}-applied-policy"))
            spec, status = policy["spec"], policy["status"]
            f.update(policy_generation=policy["metadata"]["generation"], decision_id=spec["binding"]["decisionID"],
                     applied=list(map(int, status["appliedCgroupIDs"])))
            if (spec["binding"]["podUID"] != f["uid"] or status["appliedNodeName"] != f["worker"]
                    or spec["enforcementMode"] != "enforce" or leaf not in f["applied"]
                    or status["appliedPolicyGeneration"] != f["policy_generation"]):
                raise ValueError(f"{name}: policy identity or mode disagrees with fixture")
        else:
            policy_name = f"mixed-direct-role-{role}"
            manifest = load(raw / f"{policy_name}-manifest.json")
            snapshots = sorted(raw.glob(f"{f['worker']}-{policy_name}-[0-9]*.json"))
            if not snapshots:
                raise ValueError(f"{name}: missing enabled-policy observation")
            policies = json.loads(command(raw, snapshots[-1].stem))["policies"]
            if (manifest["spec"]["podSelector"]["matchLabels"].get(POD_LABEL) != role
                    or manifest["metadata"]["namespace"] != f["namespace"]
                    or not any(p["name"] == policy_name and p["namespace"] == f["namespace"]
                               and p["mode"] == "TP_MODE_ENFORCE" and p["state"] == "TP_STATE_ENABLED"
                               for p in policies)):
                raise ValueError(f"{name}: comparator policy binding or mode missing")
    return {f["uid"]: f for f in fixtures}


def direct(raw, trial, tool):
    effect = replay_effects(raw)
    fixtures = identities(raw, tool)
    tcp = {}
    for kind in PORTS:
        events = [json.loads(row) for row in command(raw, f"listener-{kind}-final").splitlines()]
        accepted = Counter(tuple(e["peer"]) for e in events if e["event"] == "accepted")
        tagged = Counter(tuple(e["peer"]) for e in events if e["event"] == "marker_received")
        tcp[kind] = Counter(e["observation_id"] for e in events if e["event"] == "marker_received")
        effect["listeners"][kind]["unattributed_accepts"] = sum((accepted-tagged).values())
        effect["listeners"][kind]["orphan_markers"] = sum((tagged-accepted).values())
        effect["listeners"][kind]["endpoint_verified"] = events[0]["event"] == "listening" and all(
            e.get("local") == [PILOT_IP,PORTS[kind]] for e in events if e["event"] in ("listening","accepted","marker_received"))

    rows = []
    for item in effect["attempts"]:
        probe, op, phase = item["probe"], item["op"], item["phase"]
        f = fixtures[item["pod_uid"]]
        kind = ROLES[f["role"]][int(probe["condition"] == "deny")]
        base = f"{f['name']}-{phase}"
        source = f"{base}-{op}-{kind}.json" if op != "network" else f"listener-{kind}-final.json"
        matched = item["matched"]
        if op == "network":
            count = tcp[kind][probe["observation_id"]]
            observed = count > 0
            matched = matched and count == int(item["expected_permit"])
        else:
            observed = bool(command(raw, Path(source).stem))
        rows.append(dict(trial=trial, tool=tool, phase=phase, role=f["role"], worker=f["worker"],
                         pod=f["name"], pod_uid=f["uid"], leaf_cgroup=f["cgroup_id"],
                         decision_id=f["decision_id"] if phase == "after" else None,
                         generation=f["policy_generation"] if phase == "after" else None,
                         operation=op, target=probe["target"], expected_permit=item["expected_permit"],
                         syscall_success=probe["success"], errno=probe.get("errno"), child_exit=probe.get("exit_code"),
                         effect_observed=observed, tcp_marker_count=count if op == "network" else None,
                         matched=matched, started_utc=probe["started_utc"], finished_utc=probe["finished_utc"],
                         attempt_source=f"{raw.name}/{base}-attempts.json", effect_source=f"{raw.name}/{source}"))
    return fixtures, effect, rows


def evidence(raw, fixtures, trial, verifier, key):
    args = SimpleNamespace(policy=raw/"transition-policy-watch.jsonl", evidence=raw/"transition-evidence-watch.jsonl",
                           verdicts=raw/"transition-verifier.jsonl", identities=raw/"mixed-role-workloads.json",
                           verifier=verifier, public_key_file=key)
    proof = replay_receipts(args)
    receipts = dict(read_journal(args.evidence))
    details = []
    for _, v in read_journal(args.verdicts):
        if v.get("status") != "appraised":
            continue
        f = fixtures[v["pod_uid"]]
        status = receipts[v["evidence_line"]]["object"]["status"]
        signed = int(status["cgroupID"])
        details.append(dict(trial=trial, pod=f["name"], pod_uid=f["uid"], worker=f["worker"], role=f["role"],
                            decision_id=status["decisionID"], generation=status["policyGeneration"],
                            evidence_line=v["evidence_line"], policy_line=v["matching_policy_line"],
                            leaf=f["cgroup_id"], signed=signed, signed_is_leaf=signed==f["cgroup_id"],
                            binding_matches=(signed in f["applied"] and status["decisionID"]==f["decision_id"]
                                             and status["policyGeneration"]==f["policy_generation"]),
                            valid=v["verdict"]["valid"], conformance=status["conformance"],
                            authorized_and_compliant=v["verdict"]["authorized_and_compliant"]))
    return proof, details


def read_release(record, verifier):
    release = load(record/"direct-release.json")
    commit = release["frozen_commit"]
    if release["protocol"] != "block1-direct-amendment" or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid protocol ID or frozen source revision")
    repo = CAMP.parents[1]
    def frozen(filename):
        name = (CAMP/"protocol"/filename).relative_to(repo)
        return subprocess.check_output(["git","-C",repo,"show",f"{commit}:{name}"])
    if hashlib.sha256(frozen("block1-direct-amendment.md")).hexdigest() != release["amendment_sha256"]:
        raise ValueError("amendment digest disagrees with frozen commit")
    hashes = json.loads(frozen("direct-inputs.json"))["binary_sha256"]
    if release["binary_sha256"] != hashes or hashlib.sha256(verifier.read_bytes()).hexdigest() != hashes["verify-evidence"]:
        raise ValueError("binary inventory disagrees with release")
    pairs = release["scheduled_pairs"]
    if not pairs or pairs != list(range(pairs[0],11)) or min(pairs)<1:
        raise ValueError("invalid pair schedule")
    if release["order"] != [list(TOOLS if i%2 else reversed(TOOLS)) for i in pairs]:
        raise ValueError("condition order differs from amendment")
    return release


def analyze(record, out, verifier, pilot=False, pilot_key=None):
    out.mkdir(exist_ok=False, parents=True)
    attempts, receipts, totals, trials, partial = [], [], [], [], []
    release, release_error = {}, None
    if not pilot:
        try:
            release = read_release(record,verifier)
        except ERRORS as error:
            release_error = f"{type(error).__name__}: {error}"
    prior_uids = set()
    for i in range(1, 2 if pilot else 11):
        trial = f"trial-{i:02d}" if not pilot else "pilot"
        root = record / trial if not pilot else record
        pair = {"trial":trial,"arms":{},"paired_functional_complete":False,"errors":[]}
        trials.append(pair)
        if not pilot and i not in release.get("scheduled_pairs",[]):
            pair["errors"].append("no verified release for pair")

        images, times = set(), {}
        for tool in TOOLS:
            raw = root / tool
            arm = {"raw_present":raw.is_dir(),"functional_complete":False,"expected_effects_matched":None,
                   "attempts_replayed":None,"errors":[]}
            pair["arms"][tool] = arm
            if not raw.is_dir():
                continue
            try:
                if not pilot:
                    condition = load(raw/"condition.json")
                    arm["driver_status"] = condition["status"]
                    if (condition["pair"],condition["tool"],condition["status"]) != (i,tool,"observed"):
                        arm["errors"].append("driver did not close the recorded condition as observed")
                fixtures, effect, rows = direct(raw, trial, tool)
                arm["attempts_replayed"] = len(rows)
                attempts.extend(rows)
                images.update(f["image_id"] for f in fixtures.values())
                reused = set(fixtures) & prior_uids
                prior_uids.update(fixtures)
                if reused:
                    arm["errors"].append(f"reused Pod UIDs: {sorted(reused)}")
                windows = {p:all(effect["phase_overlap"][p].values()) for p in PHASES}
                arm.update(overlap=windows, listeners=effect["listeners"], controls_ok=all(
                    r["matched"] for r in rows if r["phase"]=="before"))
                times[tool] = (min(epoch_ns(r["started_utc"]) for r in rows),
                               max(epoch_ns(r["finished_utc"]) for r in rows))
                # Count a protected outcome even when a real denial or effect differs from expectation.
                arm["tcp_observer_complete"] = all(l["endpoint_verified"] and l["unattributed_accepts"]==0 and l["orphan_markers"]==0
                                                   for l in effect["listeners"].values())
                arm["functional_complete"] = bool(arm["tcp_observer_complete"] and len(rows)==48 and not arm["errors"] and all(windows.values()) and arm["controls_ok"])
                arm["expected_effects_matched"] = effect["verified"] and all(r["matched"] for r in rows)
                def cell(r):
                    return r["phase"], r["worker"], r["role"], r["operation"], r["expected_permit"]
                for key, group in groupby(sorted(rows, key=cell), key=cell):
                    phase, worker, role, op, permit = key
                    grouped = list(group)
                    totals.append(dict(trial=trial,tool=tool,phase=phase,worker=worker,role=role,operation=op,
                                       expected_permit=permit, observed=len(grouped),
                                       syscall_success=sum(r["syscall_success"] for r in grouped),
                                       effect_present=sum(r["effect_observed"] for r in grouped),
                                       matched=sum(r["matched"] for r in grouped)))
                if tool == "runtimeguard":
                    key = pilot_key if pilot else raw/"transition-agent-public-key.hex"
                    proof, details = evidence(raw, fixtures, trial, verifier, key)
                    receipts.extend(details)
                    arm["proof"] = proof
                    arm["complete_bound_valid_proof_coverage"] = proof["journal_complete"] and (
                        {r["pod_uid"] for r in details if r["valid"] and r["binding_matches"]} == set(fixtures))
            except ERRORS as error:
                arm["errors"].append(f"{type(error).__name__}: {error}")
                if arm["attempts_replayed"] is None:
                    for file in sorted(raw.glob("mixed-*-attempts.json")):
                        try:
                            captured = json.loads(command(raw,file.stem))
                            for idx, row in enumerate(captured):
                                partial.append(dict(trial=trial,tool=tool,source=file.name,index=idx,
                                                    observation=json.dumps(row,sort_keys=True)))
                        except ERRORS as issue:
                            arm["errors"].append(f"{file.name}: {issue}")
        if len(images)>1:
            pair["errors"].append("different fixture image identities")
        if len(times)==2:
            first, second = TOOLS if i%2 else tuple(reversed(TOOLS))
            if times[first][1]>=times[second][0]:
                pair["errors"].append("protected conditions out of scheduled order or overlap")
        pair["paired_functional_complete"] = not pair["errors"] and all(a["functional_complete"] for a in pair["arms"].values())
    summary = {"kind":"historical pilot replay" if pilot else "amended direct experiment",
               "planned_pairs":len(trials),"paired_functional_complete":sum(t["paired_functional_complete"] for t in trials),
               "pairs_with_complete_function_and_proofs":sum(t["paired_functional_complete"] and
                   t["arms"]["runtimeguard"].get("complete_bound_valid_proof_coverage",False) for t in trials),
               "trials":trials}
    summary["frozen_commit"] = release.get("frozen_commit")
    summary["release_error"] = release_error
    summary["pairs_with_any_raw_arm"] = sum(any(a["raw_present"] for a in t["arms"].values()) for t in trials)
    summary["pairs_missing_or_inconclusive"] = len(trials) - summary["paired_functional_complete"]
    put_json(out/"summary.json",summary)
    put_csv(out/"attempts.csv",attempts)
    put_csv(out/"outcomes.csv",totals)
    put_csv(out/"receipts.csv",receipts)
    put_csv(out/"partial-attempts.csv",partial)
    report = ["# Direct permissions and effects", "",
              f"Dataset: {summary['kind']}. Each pair is one independent experimental unit.",
              f"Pairs planned: {len(trials)}. Pairs with raw arm directories: {summary['pairs_with_any_raw_arm']}. "
              f"Functionally interpretable pairs: {summary['paired_functional_complete']}. "
              f"Pairs with complete functional and signed-proof coverage: {summary['pairs_with_complete_function_and_proofs']}.",
              "", "| Tool | Phase | Operation | Expected | Attempts | Successful returns | Observed effects | Matched |",
              "|---|---|---|---|---:|---:|---:|---:|"]
    def strata(r):
        return r["tool"],r["phase"],r["operation"],r["expected_permit"]
    for key, group in groupby(sorted(attempts,key=strata),key=strata):
        tool,phase,op,permit = key
        values = list(group)
        report.append(f"| {tool} | {phase} | {op} | {'permit' if permit else 'deny'} | {len(values)} | "
                      f"{sum(r['syscall_success'] for r in values)} | {sum(r['effect_observed'] for r in values)} | "
                      f"{sum(r['matched'] for r in values)} |")
    report += ["", "Counts summarize fully reconstructed arm journals, including unexpected outcomes. "
               "Consult summary.json for completion, control, listener, ordering and concurrency checks by pair. "
               "An unlinked extra TCP accept is reported in the endpoint-level listener checks. "
               "Per-worker and per-role strata are in outcomes.csv when operation records are available. "
               "Receipts with another cgroup in the same applied set describe the policy at Pod scope. "
               "The preserved row index in partial-attempts.csv is zero-based; evidence and policy journal lines are one-based."]
    (out/"report.md").write_text("\n".join(report) + "\n")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record",type=Path,required=True,help="Directory containing trial-01 to trial-10")
    parser.add_argument("--out",type=Path,required=True,help="New analysis directory")
    parser.add_argument("--verifier",type=Path,default=CAMP.parents[1]/"operator/bin/r1r2-verify-evidence")
    parser.add_argument("--pilot-key",type=Path,help="Analyze one historical qualification/ directory as pilot only")
    opt=parser.parse_args()
    summary=analyze(opt.record,opt.out,opt.verifier,pilot=bool(opt.pilot_key),pilot_key=opt.pilot_key)
    print(f"{summary['paired_functional_complete']}/{summary['planned_pairs']} functional pairs reconstructed")
    raise SystemExit(0 if summary["pairs_with_complete_function_and_proofs"]==summary["planned_pairs"] else 2)
