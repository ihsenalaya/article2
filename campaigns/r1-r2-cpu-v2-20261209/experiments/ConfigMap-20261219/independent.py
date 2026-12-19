"""Independent offline count of the D1 and E4-ID functional follow-up.

This program reads the raw paired snapshots and collector records. It counts
signature fields and the collector's linkage verdicts. It does not validate
signatures. Use each study's replay.py for that separate check. An adverse
observation counts in the denominator. A contradictory archive raises an error.
"""
import argparse
import base64
import csv
import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path

DESIGNS = {"D1": {"same": 10, "move": 10}, "E4": {"restart": 20, "move": 20}}
MARKER = b"Public D1 functional observation.\n"
A, B = "runtimeguard-worker-a", "runtimeguard-worker-b"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def read(path):
    raw = path.read_bytes()
    return json.loads(gzip.decompress(raw) if path.suffix == ".gz" else raw)


def table(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def observe(shot, name, leaf, plan, side, study):
    pod, final = shot["pods"][name], shot["final"][name]
    uid = pod["metadata"]["uid"]
    app, = pod["status"]["containerStatuses"]
    last, = final["status"]["containerStatuses"]
    cid = app["containerID"]
    for item in (pod, final):
        meta = item["metadata"]
        require((meta["namespace"], meta["name"], meta["uid"], item["spec"]["nodeName"]) ==
                (plan["namespace"], name, uid, plan[side]), "Pod identity")
    require(leaf["uid"] == uid and leaf["cid"] == cid == last["containerID"]
            and leaf["container"] == app["name"] == last["name"] == "workload", "container join")
    policy = shot["policies"][name]
    s = policy["status"]
    gen = policy["metadata"]["generation"]
    conditions = s.get("conditions", [])
    active = (s.get("decision") == "active" and s.get("verificationStatus") == "Verified"
              and s.get("observedGeneration") == gen == s.get("appliedPolicyGeneration")
              and any(c["type"] == "EnforcementReady" and c["status"] == "True"
                      and c.get("observedGeneration") == gen for c in conditions))
    rejected = [c for c in conditions if c["type"] == "Verified" and c["status"] == "False"]
    size_error = any('ConfigMap "runtime-guard-decision-ledger"' in c.get("message", "")
                     and "Too long: must have at most 1048576 bytes" in c["message"] for c in rejected)
    report = shot["reports"][name]["status"]
    group = str(leaf["leaf_id"])
    counts = dict(states=1, active=active,
                  signature_fields=bool((report.get("signature") or {}).get("signature")),
                  listed_leaf=group in map(str, s.get("appliedCgroupIDs", [])),
                  report_leaf=group == str(report.get("cgroupID", "")),
                  replay_labels=any(c.get("reason") == "ReplayDetected" for c in rejected),
                  size_errors=size_error)
    if study == "D1":
        receipt = shot["reads"][name]
        data = base64.b64decode(receipt["output"], validate=True)
        require(receipt["uid"] == uid and receipt["container_id"] == cid
                and receipt["path"] == "/proof/d1-allowed.txt"
                and len(data) == receipt["bytes"]
                and hashlib.sha256(data).hexdigest() == receipt["sha256"], "marker receipt")
        counts["allowed"] = receipt["exit"] == 0 and data == MARKER
    return dict(uid=uid, cid=cid, group=(shot["scope"]["boot"], group),
                node=plan[side], parent=leaf["parent_id"], restarts=app["restartCount"],
                policy=policy["metadata"]["uid"], decision=shot["decisions"][name]["metadata"]["uid"],
                token=shot["issued"][name]["sha256"], counts=counts)


def compare(first, second, pair, kind, study):
    require((first["uid"], second["uid"]) == (pair["first_uid"], pair["second_uid"]), "pair join")
    replace = kind != "restart"

    def changed(key):
        return first[key] != second[key]

    def both(key):
        return first["counts"][key] and second["counts"][key]

    identity = (changed("uid") == replace and changed("node") == (kind == "move")
                and changed("cid") and changed("group"))
    active_pair = both("active") and changed("policy") == replace
    require(type(pair["linked_pair"]) is bool, "linkage type")
    counts = dict(pairs=1, both_active=active_pair, both_report_leaf=both("report_leaf"),
                  both_listed_leaf=both("listed_leaf"), declared_linked_pairs=pair["linked_pair"])
    if pair["linked_pair"]:
        require(active_pair and both("signature_fields") and changed("decision") == replace,
                "linked pair lacks active, signed decision context")
    if study == "D1":
        require(pair["identity"] == identity and pair["policy_pair"] == active_pair
                and pair["allowed_pair"] == both("allowed"), "D1 paired outcome")
        counts["both_allowed"] = both("allowed")
    else:
        identity = (identity and changed("policy") == changed("decision") == changed("token") == replace
                    and first["restarts"] == 0 and second["restarts"] == int(not replace)
                    and (replace or not changed("parent")))
        require(pair["lifecycle"] == identity and pair["both_applied_leaf"] == both("listed_leaf"),
                "E4-ID paired outcome")
        require(type(pair["signed_pair"]) is bool and
                (not pair["signed_pair"] or both("signature_fields")), "signature field coverage")
        counts["declared_signed_pairs"] = pair["signed_pair"]
    counts["expected_identity"] = identity
    return counts


def batch(folder, plan, study):
    names = set(plan["names"])
    kind = plan["kind"]
    require(len(names) == plan["count"] == DESIGNS[study][kind], "batch size")
    require((plan["first"], plan["second"]) == (A, B if kind == "move" else A), "worker roster")
    sides = []
    summary = Counter()
    for side in ("first", "second"):
        shot = read(folder / (side + ".json.gz"))
        for section in ("pods", "final", "policies", "decisions", "issued", "reports"):
            require(set(shot[section]) == names, "incomplete "+section)
        if study == "D1":
            require(set(shot["reads"]) == names, "read coverage")
        scope = shot["scope"]
        leaves = {item["name"]: item for item in scope["entries"]}
        require(scope["node"] == plan[side] and scope["clock"] == "CLOCK_MONOTONIC"
                and len(scope["entries"]) == len(names) and set(leaves) == names, "observer coverage")
        states = {n: observe(shot, n, leaves[n], plan, side, study) for n in names}
        diag = read(folder / (side+"-ledger.json"))
        for key in ("size_errors", "replay_labels"):
            require(diag[key] == sum(s["counts"][key] for s in states.values()), "storage count "+key)
        require(diag["policies"] == len(states), "policy denominator")
        for state in states.values():
            summary.update(state["counts"])
        sides.append(states)
    pairs = read(folder / "pairs.json")
    require(len(pairs) == len(names) and {r["name"] for r in pairs} == names, "pair coverage")
    require({p["rep"] for p in pairs} == set(range(1, len(names)+1)), "repetition inventory")
    for p in pairs:
        n = p["name"]
        require(p["attempt"] == plan["id"] and p["rep"] == int(n[-2:])
                and p.get("placement", p.get("kind")) == kind, "attempt join")
        summary.update(compare(sides[0][n], sides[1][n], p, kind, study))
    return summary, sides


def crosscheck(results, study, rows, counts):
    pairs, states = table(results / "pairs.csv"), table(results / "states.csv")
    states = [s for s in states if s["phase"] == "study"]
    require(len(pairs) == counts["pairs"] and len(states) == counts["states"], "CSV denominators")
    require({(s["attempt"], s["name"], s["side"], s["uid"], s["cid"]) for s in states} == rows,
            "state CSV coverage")
    require({(p["attempt"], p["name"], p["first_uid"]) for p in pairs}
            == {(a, n, uid) for a, n, side, uid, cid in rows if side == "first"}, "pair CSV roster")
    for col, key in [("report_leaf", "report_leaf"),
                     ("policy_active" if study == "D1" else "active", "active"),
                     ("listed_leaf" if study == "D1" else "applied_leaf", "listed_leaf")]:
        require(sum(s[col] == "True" for s in states) == counts[key], "state CSV "+key)
    require(sum(p["linked_pair"] == "True" for p in pairs) == counts["declared_linked_pairs"],
            "pair CSV linkage")
    closure = read(results / "closure.json")
    fields = ({"functional_pairs":"pairs", "identity_pairs":"expected_identity",
               "successful_reads":"allowed", "ledger_size_errors":"size_errors",
               "rg_linked_pairs":"declared_linked_pairs", "policy_active_states":"active"}
              if study=="D1" else
              {"pairs":"pairs", "lifecycle":"expected_identity", "linked":"declared_linked_pairs",
               "size_errors":"size_errors", "active":"active"})
    require(closure["states"] == counts["states"] and closure["unfilled_slots"] == 0, "closure coverage")
    for col, key in fields.items():
        require(closure[col] == counts[key], "closure "+col)


def audit(root, study):
    base = root / study
    groups, rows = {}, set()
    pilots = held = 0
    for folder in sorted(base.glob("sessions/*/attempts/*")):
        meta, plan = read(folder / "result.json"), read(folder / "plan.json")
        require(meta["id"] == folder.name == plan["id"] and meta["session"] == folder.parent.parent.name
                and all(meta[k] == plan[k] for k in ("kind","phase","count")), "attempt metadata")
        require(meta["status"] in ("held","complete") and plan["phase"] in ("pilot","study"), "scope")
        if meta["status"] == "held":
            held += 1
            continue
        if plan["phase"] == "pilot":
            pilots += 1
            continue
        group = plan["kind"]
        require(group in DESIGNS[study] and group not in groups
                and plan.get("tool","runtimeguard") == "runtimeguard", "unexpected study cohort")
        groups[group], sides = batch(folder, plan, study)
        checks = ({"identity":"expected_identity", "policy_pair":"both_active",
                   "allowed_pair":"both_allowed", "linked_pair":"declared_linked_pairs"}
                  if study == "D1" else
                  {"lifecycle":"expected_identity", "signed":"declared_signed_pairs",
                   "linked":"declared_linked_pairs"})
        require(all(meta[k] == groups[group][v] for k,v in checks.items()), "batch totals")
        for side, states in zip(("first", "second"), sides):
            rows.update((folder.name, name, side, s["uid"], s["cid"]) for name, s in states.items())
    require(set(groups) == set(DESIGNS[study]), "incomplete roster")
    counts = Counter()
    for group in groups.values():
        counts.update(group)
    require(len(rows) == len({row[-1] for row in rows}) == counts["states"], "container inventory")
    results = base / "results"
    if results.exists():
        crosscheck(results, study, rows, counts)
    return dict(study=study, groups=groups, totals=counts, excluded_complete_pilots=pilots,
                excluded_held_attempts=held, results_crosschecked=results.exists(),
                cryptographic_verification_performed=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--study", required=True, choices=tuple(DESIGNS))
    args = parser.parse_args()
    print(json.dumps(audit(args.root, args.study), indent=2, sort_keys=True))
