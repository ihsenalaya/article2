"""Join the two incident cohorts and new observations without pooling them."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path
from independent import read, table, require, DESIGNS
from prepare import SOURCES, HERE
import capacity


def true(row, column):
    value = row[column]
    require(value in ("True", "False"), "unexpected outcome for "+column)
    return value == "True"


def cohort(folder, study, group, period):
    def selected(row):
        return (row.get("phase", "study") == "study" and row.get("tool", "runtimeguard") == "runtimeguard"
                and row["placement" if study == "D1" else "kind"] == group)

    pairs = [p for p in table(folder/"results/pairs.csv") if selected(p)]
    states = [s for s in table(folder/"results/states.csv") if selected(s)]
    count = DESIGNS[study][group]
    require(len(pairs) == count and len(states) == 2*count and
            {int(p["rep"]) for p in pairs} == set(range(1, count+1)), "cohort coverage")
    by_subject = defaultdict(dict)
    for s in states:
        by_subject[s["attempt"],s["name"]][s["side"]] = s
    both = 0
    for p in pairs:
        obs = by_subject[p["attempt"],p["name"]]
        require(set(obs) == {"first", "second"} and
                all(x["uid"] == p[k+"_uid"] for k,x in obs.items()), "pair identity")
        both += all(true(x, "report_leaf") for x in obs.values())

    raw = {"size_errors":0, "replay_labels":0, "two_ids":0, "first_id_named":0}
    for ref in {s["attempt"] for s in states}:
        path, = list(folder.glob("sessions/*/attempts/"+ref))
        for side in ("first", "second"):
            shot = read(path/(side+".json.gz"))
            target = {s["name"]:s for s in states if s["attempt"] == ref and s["side"] == side}
            require(set(target) == set(shot["policies"]) == set(shot["reports"]), "snapshot coverage")
            diagnostic = capacity.diagnostics(shot)
            for name in ("size_errors","replay_labels"):
                raw[name] += diagnostic[name]
            leaves = {n["name"]:n for n in shot["scope"]["entries"]}
            for name,s in target.items():
                listed = list(map(str,shot["policies"][name]["status"].get("appliedCgroupIDs",[])))
                named = str(shot["reports"][name]["status"].get("cgroupID",""))
                group_id = str(leaves[name]["leaf_id"])
                require(leaves[name]["uid"] == s["uid"] and leaves[name]["cid"] == s["cid"]
                        and (named == group_id) == true(s,"report_leaf")
                        and (group_id in listed) == true(s,"listed_leaf" if study=="D1" else "applied_leaf"),
                        "raw attribution")
                raw["two_ids"] += len(listed)==2
                raw["first_id_named"] += bool(listed) and named==listed[0]

    def count_true(rows,key):
        return sum(true(r,key) for r in rows)

    return dict(period=period,study=study,group=group,pairs=count,states=len(states),
                expected_identity=count_true(pairs,"identity" if study=="D1" else "lifecycle"),
                linked_pairs=count_true(pairs,"linked_pair"),
                active=count_true(states,"policy_active" if study=="D1" else "active"),
                signed=count_true(states,"signature"),listed=count_true(states,"listed_leaf" if study=="D1" else "applied_leaf"),
                named=count_true(states,"report_leaf"),both_named=both,
                allowed=count_true(states,"allowed") if study=="D1" else "",**raw)


def summarize(original, historical_only=False):
    for study,groups in DESIGNS.items():
        for group in groups:
            yield cohort(original/SOURCES[study],study,group,"original")
            if not historical_only:
                yield cohort(HERE/study,study,group,"follow-up")


def checks():
    rows = []
    for study in DESIGNS:
        for folder in ("sessions","interrupted"):
            for p in sorted((HERE/study/folder).glob("*/**/capacity.json")):
                session = p.relative_to(HERE/study/folder).parts[0]
                plan = read(p.parent/"plan.json") if (p.parent/"plan.json").exists() else {}
                receipt = read(p)
                require(receipt["used_bytes"]+receipt["free_bytes"] == capacity.LIMIT and
                        receipt["required_free_bytes"] == receipt["planned_records"]*1024+65536 and
                        receipt["admitted"] == (receipt["free_bytes"]>=receipt["required_free_bytes"]),
                        "capacity arithmetic")
                rows.append(dict(study=study,archive=folder,session=session,attempt=plan.get("id",""),
                                 phase=plan.get("phase","admission"),group=plan.get("kind",""),**receipt))
    return sorted(rows,key=lambda r:r["utc"])


def write(path,rows):
    with path.open("x",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiments",type=Path,default=HERE.parent)
    parser.add_argument("dest",type=Path)
    opt=parser.parse_args()
    summary=list(summarize(opt.experiments))
    capacities=checks()
    opt.dest.mkdir(parents=True,exist_ok=True)
    write(opt.dest/"summary.csv",summary)
    write(opt.dest/"capacity_audit.csv",capacities)
