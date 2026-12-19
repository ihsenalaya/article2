"""Reconcile published identities and study labels offline at the pinned Git revision."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess

REV = "55758368e57390195d57a56d3f069047076edfae"
CAMP = "campaigns/r1-r2-cpu-v2-20261209/"
LEGACY = "experiments/LEGACY/LEGACY-R1-20261218/results/"
OLD = "artifacts/experiments/pod-recreation/"
PILOT = "azure/qualification-20261209/recreation-20261209T1808Z/runtimeguard/qualification/"
sources = {}


def need(ok, what):
    if not ok:
        raise ValueError(what)


def get(name):
    path = name if name.startswith("artifacts/") else CAMP + name
    raw = subprocess.check_output(["git", "cat-file", "blob", REV + ":" + path])
    sources[path] = hashlib.sha256(raw).hexdigest()
    return raw.decode("utf-8-sig")


def obj(name):
    return json.loads(get(name))


def rows(name):
    return list(csv.DictReader(io.StringIO(get(name))))


def legacy():
    slots = [r for r in rows(LEGACY + "deployments.csv") if r["series"] == "E4"]
    pods = [r for r in rows(LEGACY + "uids.csv") if r["series"] == "E4"]
    reports = rows(LEGACY + "e4_reports.csv")
    need(len(slots) == len({s["slot"] for s in slots}) == 5, "legacy wave inventory")
    for field in ("uid", "name", "span_cid"):
        need(len(pods) == len({r[field] for r in pods if r[field]}) == 500, "legacy " + field)
    need(len(reports) == 923, "legacy report count")
    for slot in slots:
        ident = slot["slot"]
        group = [r for r in pods if r["slot"] == ident]
        logs = [r for r in reports if r["slot"] == ident]
        uids = {r["uid"] for r in group}
        need(len(group) == int(slot["created"]) == 100, ident)
        need({r["uid"] for r in logs} == uids and len(logs) == int(slot["reports_signed"]), ident)
        need(all(r["reported_uid"] == r["uid"] and r["valid"] == r["ed25519"] == "True"
                 and r["mode"] == "simulated" for r in logs), ident)
        need(all(r["attempt"] == slot["attempt"] for r in group + logs), ident)
        windows = {(int(r["window_start_ns"]),int(r["window_end_ns"])) for r in group}
        need(len(windows) == 1, ident)
        begin, end = windows.pop()
        need(end - begin == 40_000_000_000, ident)
        joint = sum(r["running_40s"] == r["verified_40s"] == "yes" for r in group)
        need(joint == int(slot["joint_40s"]) == 100, ident)
        yield dict(series=ident, attempt=slot["attempt"], distinct_uids=len(uids),
                   running_and_covered_40s=joint, signed_reports=len(logs),
                   positive_in_window=sum(r["positive_40s"] == "True" for r in group),
                   drops=int(slot["hold_dropped"]))


def transitions():
    original = [json.loads(s) for s in get(OLD+"raw/d1-pod-recreation.jsonl").splitlines()]
    saved = rows(OLD+"processed/d1-pod-recreation-per-rep.csv")
    def key(r):
        return r["pod_name"], r["uid_a"], r["uid_b"]
    need(len(original) == len(saved) == 10 and {key(r) for r in original} == {key(r) for r in saved},
         "historical pair join")
    need(len({r[k] for r in original for k in ("uid_a","uid_b")}) == 20, "replacement UIDs")
    for r in original:
        yield dict(source="historical D1", record=r["pod_name"], uid_before=r["uid_a"],
                   uid_after=r["uid_b"], relation="distinct Pods", disposition="submission build")
    pilot = obj(PILOT+"recreation-observations.json")
    chain = [pilot[k] for k in ("original","same-worker","other-worker")]
    need(all(r["uid"] == r["policy"]["bound_pod_uid"] for r in chain), "pilot binding")
    need(len({r["uid"] for r in chain}) == len({r["container_id"] for r in chain}) == 3, "pilot UIDs")
    for i, label in enumerate(("same worker","other worker")):
        a, b = chain[i:i+2]
        need((a["worker"] == b["worker"]) == (i == 0), label)
        yield dict(source="qualification", record=label, uid_before=a["uid"], uid_after=b["uid"],
                   relation="distinct Pods", disposition="pilot only")
    used = set()
    for series in ("A","B"):
        root = "experiments/REXT/REXT-R2-20261217-"+series+"/"
        restart = [r for r in rows(root+"report/slots.csv") if r["case"] == "case3" and r["cls"] == "evaluable"]
        need(len(restart) == len({r["position"] for r in restart}) == 10, "REXT "+series)
        for r in restart:
            slot = r["slot"]
            prefix = root+"records/"+slot+"/"
            a, b = (obj(prefix+f) for f in ("pod-before-restart.json","pod-restarted.json"))
            need(a["uid"] == b["uid"] and a["node"] == b["node"] and a["uid"] not in used, slot)
            used.add(a["uid"])
            need(a["container"] != b["container"] and b["restarts"] == a["restarts"]+1, slot)
            need(obj(prefix+"D-revoked.json")["status"]["decision"] == "revoked", slot)
            yield dict(source="REXT "+series, record=slot, uid_before=a["uid"], uid_after=b["uid"],
                       relation="new container in same Pod", disposition="revocation study")


def other():
    core = rows("protocol/S00-R4-20261216-H/slots.csv")
    extra = rows("experiments/S/S8-R1-20261217-C/report/starts.csv")
    common = {r["slot"] for r in core} & {r["slot"] for r in extra}
    need(len(core) == 120 and len(extra) == 435 and len(common) == 25, "startup population")
    need({r["slot"] for r in extra if r["source"] == "reused"} == common, "startup overlap")
    e3 = obj("experiments/E3/E3-R2-20261217-B/report/results.json")
    need(e3["positions"] == e3["evaluable"] == 1, "E3")
    return dict(S_roster=len(core), S8_rows=len(extra), S8_reused_from_S=len(common), E3_positions=1)


def write(items, name):
    buf = io.StringIO()
    out = csv.DictWriter(buf, list(items[0]), lineterminator="\n")
    out.writeheader()
    out.writerows(items)
    return name, buf.getvalue().encode()


def build():
    waves = list(legacy())
    pairs = list(transitions())
    data = dict(revision=REV, legacy_waves=len(waves),
                legacy_joint=sum(r["running_and_covered_40s"] for r in waves),
                legacy_reports=sum(r["signed_reports"] for r in waves),
                legacy_positive=sum(r["positive_in_window"] for r in waves),
                historical_pairs=10, pilot_pairs=2, revocation_pairs=20, **other())
    records = [dict(path=p,sha256=v) for p,v in sorted(sources.items())]
    return dict([write(waves,"legacy.csv"), write(pairs,"identity-inventory.csv"),
                 write(records,"inputs.csv"), ("counts.json", (json.dumps(data, indent=2)+"\n").encode())])


if __name__ == "__main__":
    cmd = argparse.ArgumentParser(description=__doc__)
    cmd.add_argument("--write", type=Path)
    target = cmd.parse_args().write
    files = build()
    if target:
        target.mkdir(parents=True,exist_ok=False)
        for key, data in files.items():
            (target/key).write_bytes(data)
    else:
        for key, data in files.items():
            need((Path(__file__).parent/"verified"/key).read_bytes() == data, key)
    print(files["counts.json"].decode(), len(sources), "input digests")
