"""Public integrity replay. Does not read the protected source records."""
import collections
import hashlib
import json
from pathlib import Path
import sys


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def need(ok):
    if not ok:
        raise ValueError("unexpected ledger contents")


def verify(folder):
    expected = json.loads((folder/"summary.json").read_bytes())
    tip = "0"*64
    entries = {}
    counts = collections.Counter()
    cases = collections.Counter()
    concurrent = collections.Counter()
    for i, line in enumerate((folder/"negative-ledger.jsonl").read_bytes().splitlines()):
        row = json.loads(line)
        need(canon(row) == line and row["previous"] == tip and row["may_release"] is False
             and row["physical_runs"] == 0 and row["historical_only"] is True)
        tip = hashlib.sha256(line).hexdigest()
        if i == 0:
            need(row["state"] == "opened" and expected["archive_scope"] == row["scope"])
            continue
        key = row["replay_id"]
        obj = [row["case"], row["source_sha256"], row["method"]]
        need(key == hashlib.sha256(canon(obj)).hexdigest())
        if row["state"] == "reserved":
            need(key not in entries)
            entries[key] = False
            continue
        need(entries.get(key) is False and row["state"] in ("unexpected","diagnostic","missing","rejected"))
        entries[key] = True
        cases[row["case"],row["state"]] += 1
        counts[row["state"]] += 1
        if row["case"] == "expired" and row["state"] == "rejected":
            need(row["verification"]["signature_verified"] is True and
                 "monitor-heartbeat-fresh" in row["verification"]["failed_checks"])
            concurrent.update(row["additional_failures"])
        if row["case"] == "incomplete" and row["state"] == "diagnostic":
            need(row["verification"]["signature_verified"] is False and
                 "observation-completeness" in row["verification"]["failed_checks"])
    need(entries and all(entries.values()) and expected["replay_sha256"] == tip and
         expected["physical_runs"] == expected["keys_released"] == 0 and
         expected["historical_only"] is True and expected["totals"] == dict(counts))
    need(expected["by_case"] == [dict(case=k,state=s,count=n) for (k,s),n in sorted(cases.items())])
    need(expected["verified_positive_reports"] == sum(n for (k,s),n in cases.items() if k=="wrong_d"))
    need(expected["platform_contexts"] == sum(n for (k,s),n in cases.items() if k=="uncertified"))
    need(expected["signed_guard_requests"] == sum(n for (k,s),n in cases.items() if k=="wrong_lot"))
    return dict(valid_chain=True, entries=len(entries), totals=dict(counts),
                heartbeat_cofailures=dict(concurrent), physical_runs=0)


if __name__=="__main__":
    print(canon(verify(Path(sys.argv[1]))).decode())
