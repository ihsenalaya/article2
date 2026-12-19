"""Audit only the D1 study. Retain the registered observation in each state."""
import argparse
import csv
import io
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
D1 = HERE
sys.path.insert(0, str(D1))
import integrity
import replay
from report_check import verify_report
from verify import load, PINS


def require(ok, label):
    if not ok:
        raise ValueError(label)


def table(filename):
    with (D1/"results"/filename).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def scope_check(shot, row):
    subject, = [x for x in shot["scope"]["entries"] if x["name"] == row["name"]]
    uid, cid = row["uid"], row["cid"]
    directory = "kubepods-besteffort-pod" + uid.replace("-", "_") + ".slice"
    path = "/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice/" + directory
    require(cid.startswith("containerd://") and
            subject["path"] == path + "/cri-containerd-" + cid.split("//")[1] + ".scope",
            "scope path")
    require(subject["populated"] and subject["uid"] == uid and subject["cid"] == cid and
            subject["leaf_id"] == row["leaf_id"] and subject["parent_id"] == row["parent_id"]
            and subject["leaf_id"] != subject["parent_id"], "measured subject")
    require(shot["scope"]["node"] == row["node"] and shot["scope"]["boot"] == row["boot"],
            "worker and boot")
    for section in ("pods", "final"):
        pod = shot[section][row["name"]]
        container, = pod["status"]["containerStatuses"]
        require(pod["metadata"]["uid"] == uid and container["containerID"] == cid, "Pod observation")
    receipt = shot["reads"][row["name"]]
    require(receipt["uid"] == uid and receipt["container_id"] == cid, "read identity")


def sightings(folder, details):
    """Include every report seen during settling and retirement, including repeated payloads."""
    states = {(r["name"], r["uid"]):r for r in details}
    history = {key:[] for key in states}
    for kind in ("status", "retire-T"):
        for path in sorted(folder.glob("read-*-"+kind+".json.gz")):
            raw = load(path)
            reports = raw["reports"] if kind == "status" else raw
            for name, obj in reports.items():
                key = name, obj["status"]["podUID"]
                row = states[key]
                if kind == "status":
                    require(raw["side"] == row["side"], "poll side")
                v = verify_report(obj, PINS[row["node"]], namespace=row["namespace"], name=name,
                                  uid=row["uid"], node=row["node"], generation=row["generation"],
                                  policy_name=row["policy_name"])
                require(v["valid"] and v["report_uid"] == row["report_uid"] and
                        v["decision_hash"] == row["decision_hash"] and
                        v["policy_hash"] == row["policy_hash"], "signed subject and context")
                history[key].append((kind, v["payload_digest"], str(v["cgroup_id"])))
    return history


def observations():
    for batch in table("attempts.csv"):
        if batch["phase"] != "study":
            continue
        require(batch["status"] == "complete" and batch["tool"] == "runtimeguard", "study coverage")
        folder = D1/"sessions"/batch["session"]/"attempts"/batch["id"]
        plan = load(folder/"plan.json")
        _, states, details = replay.process(folder, plan, load(folder/"result.json"))
        shots = {side:load(folder/(side+".json.gz")) for side in ("first", "second")}
        by_state = {(r["name"], r["side"]):r for r in states}
        for row in details:
            status = shots[row["side"]]["reports"][row["name"]]["status"]
            row.update(policy_hash=status["policyHash"], decision_hash=status["decisionHash"])
        history = sightings(folder, details)
        for row in sorted(details, key=lambda x:(x["name"], x["side"])):
            name, side = row["name"], row["side"]
            state = by_state[name,side]
            shot = shots[side]
            scope_check(shot, row)
            listed = [str(n) for n in shot["policies"][name]["status"]["appliedCgroupIDs"]]
            signed, measured = str(row["reported_group"]), str(row["leaf_id"])
            require(len(set(listed)) == len(listed) == 2 and all(n.isdigit() for n in listed),
                    "applied inventory")
            direct = signed == measured
            require(direct == state["report_leaf"] == row["report_leaf"] and
                    (measured in listed) == row["applied_leaf"] and state["uid"] == row["uid"]
                    and state["cid"] == row["cid"], "state consistency")
            seen = history[name,row["uid"]]
            require(("status", row["report_digest"], signed) in seen, "selected payload missing")
            yield dict(group=row["kind"], repetition=state["rep"], side=side,
                       worker=row["node"], measured_cgroup=measured, signed_cgroup=signed,
                       direct=direct, applied_first=listed[0], applied_second=listed[1],
                       measured_in_list=measured in listed, signed_in_list=signed in listed,
                       pod_parent=row["parent_id"], signed_parent=signed==str(row["parent_id"]),
                       status_sightings=sum(k=="status" for k,_,_ in seen),
                       retirement_sightings=sum(k=="retire-T" for k,_,_ in seen),
                       unique_payloads=len({digest for _,digest,_ in seen}),
                       alternate_direct_payloads=len({d for _,d,c in seen
                                                      if c==measured and d!=row["report_digest"]}),
                       distinct_signed_ids=len({c for _,_,c in seen}),
                       policy_active=row["active"], signature_valid=row["signature"],
                       linked=row["linked"], allowed=state["allowed"],
                       boot=row["boot"], pod=name, pod_uid=row["uid"], container_id=row["cid"],
                       policy_uid=row["policy_uid"], report_uid=row["report_uid"],
                       selected_digest=row["report_digest"],
                       snapshot=(folder/(side+".json.gz")).relative_to(D1).as_posix())


def totals(rows):
    groups = {}
    for kind in ("same","move"):
        sample = [r for r in rows if r["group"]==kind]
        index = {(r["repetition"],r["side"]):r["direct"] for r in sample}
        require(len(index)==len(sample)==20,"cohort states")
        hits = [sum(index[i,s] for s in ("first","second")) for i in range(1,11)]
        groups[kind] = dict(direct=sum(hits), both=hits.count(2),
                            one=hits.count(1), neither=hits.count(0))
    require(len(rows)==40 and len({r["pod_uid"] for r in rows})==40
            and len({r["report_uid"] for r in rows})==40,"study roster")
    def key(r, field):
        return r["worker"],r["boot"],str(r[field])
    leaves = {key(r,"measured_cgroup") for r in rows}
    parents = {key(r,"pod_parent") for r in rows}
    require(len(leaves)==40,"duplicate measured identities")
    other = [r for r in rows if not r["direct"]]
    require(all(r["signed_in_list"] and r["measured_in_list"] for r in rows),"outside applied list")
    c = load(D1/"results/closure.json")
    for field, column in (("report_leaf_states","direct"),("listed_leaf_states","measured_in_list"),
                          ("successful_reads","allowed"),("policy_active_states","policy_active"),
                          ("signature_states","signature_valid")):
        require(c[field]==sum(r[column] for r in rows),field)
    require(sum(v["both"] for v in groups.values())==c["both_report_leaf"],"pair agreement")
    return dict(pairs=c["functional_pairs"],identity_changed=c["identity_pairs"],
                both_active=c["active_pairs"],both_linked=c["rg_linked_pairs"],
                states=len(rows), reads=c["successful_reads"], valid_signatures=c["signature_states"],
                active_states=c["policy_active_states"],size_errors=c["ledger_size_errors"],
                measured_in_list=c["listed_leaf_states"], missing_slots=c["unfilled_slots"],
                direct=c["report_leaf_states"], other_listed=len(other),
                first_listed_signed=sum(r["signed_cgroup"]==r["applied_first"] for r in rows),
                other_matching_any_measured_leaf_or_parent=sum(key(r,"signed_cgroup") in (leaves|parents)
                                                               for r in other),
                groups=groups,
                status_sightings=sum(r["status_sightings"] for r in rows),
                retirement_sightings=sum(r["retirement_sightings"] for r in rows),
                unique_payloads=sum(r["unique_payloads"] for r in rows),
                other_sightings=sum(r["status_sightings"]+r["retirement_sightings"] for r in other),
                other_unique_payloads=sum(r["unique_payloads"] for r in other),
                other_direct_payloads=sum(r["alternate_direct_payloads"] for r in other),
                states_with_multiple_signed_ids=sum(r["distinct_signed_ids"]>1 for r in rows))


def csv_bytes(rows):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()


def by_order(rows):
    for_group=[]
    for group in ("same","move"):
        for side in ("first","second"):
            states=[s for s in rows if s["group"]==group and s["side"]==side]
            require(len(states)==10, "group denominator")
            for key in ("applied_first","applied_second"):
                members=[s for s in states if s["measured_cgroup"]==s[key]]
                for_group.append(dict(group=group,side=side,workload_position=key,
                                      observations=len(members),direct=sum(s["direct"] for s in members),
                                      repetitions=" ".join("%02d" % s["repetition"] for s in members)))
    return for_group


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="write to a fresh directory instead of checking saved files")
    dest = parser.parse_args().out
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/"replication"
        replay.main(D1, path)
        if dest is None:
            integrity.verify(D1, path)
        else:
            require(integrity.index(path)==integrity.index(D1/"results"),"replayed outputs")
    rows = list(observations())
    summary = totals(rows)
    summary["workload_second"]=sum(r["measured_cgroup"]==r["applied_second"] for r in rows)
    files = {"states.csv":csv_bytes(rows),
             "order.csv":csv_bytes(by_order(rows)),
             "summary.json":(json.dumps(summary,indent=2,sort_keys=True)+"\n").encode()}
    if dest is not None:
        dest.mkdir(exist_ok=False)
        for name, raw in files.items():
            (dest/name).write_bytes(raw)
    else:
        for name, raw in files.items():
            require((HERE/"attribution"/name).read_bytes()==raw, "reproduction mismatch for "+name)
    print(files["summary.json"].decode(), end="")


if __name__=="__main__":
    main()
