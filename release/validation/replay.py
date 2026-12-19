"""Verify the bundled local observations and the separate, unpaced table readback."""
import json
import math
from pathlib import Path
import re
from statistics import median

ROOT = Path(__file__).resolve().parent


def check(ok, message):
    if not ok:
        raise ValueError(message)


def operator(name):
    rows = [json.loads(line) for line in (ROOT / f"operator-{name}.jsonl").read_text().splitlines()]
    check(rows[0]["scope"] == "envtest-operator-only", "wrong experiment")
    issued, verified, versions = {}, {}, {}
    ledger = {}
    counts = {0: 1, 0.1: 3, 1: 5, 10: 600 if name == "c" else 30}
    for r in rows[1:]:
        kind = r["event"]
        if kind == "ledger":
            hz = r["hz"]
            check(hz not in ledger and r["entry"]["decisionVersion"] == len(issued), "wrong final version")
            check(r["entry"]["sourceUID"] and r["entry"]["decisionID"] == "default/local-sync", "wrong owner")
            ledger[hz] = r["entry"]["sourceUID"]
            continue
        v = r["version"]
        if kind == "issue":
            check(r["accepted"] is True and v == len(issued) + 1 and r["hz"] in counts, "issue sequence")
            check(r["start_ns"] <= r["end_ns"] and len(r["hash"]) == 64, "invalid request")
            issued[v] = r
            continue
        check(kind == "watch" and r["type"] in ("ADDED", "MODIFIED"), "invalid watch")
        s = r["status"]
        check(not s.get("appliedPolicyGeneration"), "no worker was present")
        if not v:
            check(not verified and s.get("decision") in (None, "pending"), "unexpected initial state")
            continue
        src = issued[v]
        check(src["hash"] == r["hash"], "decision binding mismatch")
        if "rule" in src:
            check(r["fileAccess"] == {"defaultAction": "deny", "allowedPathPrefixes": [src["rule"]]}, "rule mismatch")
        if s.get("observedGeneration") != r["generation"]:
            continue
        check(s["decision"] == "active" and s["verificationStatus"] == "Verified", "unverified status")
        conditions = {c["type"] for c in s["conditions"]
                      if c["status"] == "True" and c["observedGeneration"] == r["generation"]}
        check({"Verified", "Ready"} <= conditions, "conditions stale")
        check(r["seen_ns"] >= src["start_ns"], "non-monotonic receipt")
        if v in versions:
            check(versions[v] == r["generation"], "duplicate publication")
        versions[v] = r["generation"]
        verified.setdefault(v, r["seen_ns"])

    check(set(issued) == set(verified) and set(ledger) == set(counts) and len(set(ledger.values())) == 1,
          "incomplete local run")
    check(list(versions.values()) == sorted(set(versions.values())), "out-of-order generation")
    for hz, n in counts.items():
        vs = [v for v in issued if issued[v]["hz"] == hz]
        check(len(vs) == n, "incorrect denominator")
        if not hz:
            continue
        elapsed = (issued[vs[-1]]["start_ns"] - issued[vs[0]]["start_ns"]) / 1e9
        delays = sorted((verified[v] - issued[v]["start_ns"]) / 1e6 for v in vs)
        within = sum(verified[v] <= issued[v]["target_ns"] + round(1e9 / hz) for v in vs)
        print(f"{name},{hz},{n},{(n-1)/elapsed:.6f},{median(delays):.3f},"
              f"{delays[math.ceil(0.95*n)-1]:.3f},{max(delays):.3f},{within}")
    return {v: (versions[v], r.get("rule")) for v, r in issued.items() if r["hz"] == 10}


def path_hash(path):
    value = 0xcbf29ce484222325
    for byte in path.encode():
        value = (value ^ byte) * 0x100000001b3 % (1 << 64)
    return f"{value:016x}"


def tables(expected):
    log = (ROOT / "kernel.txt").read_text()
    check("TEST_RC=0" in log and "--- FAIL" not in log and "table readbacks=600 final keys=200" in log,
          "kernel suite did not complete")
    matches = re.findall(r"readback version=(\d+) key_index=(\d+) generation=(\d+) hash=([0-9a-f]{16}) previous_removed=true", log)
    check(len(matches) == len(expected) == 600, "wrong readback count")
    for index, (version, key, generation, value) in enumerate(matches):
        g, rule = expected.pop(int(version))
        check(int(generation) == g and value == path_hash(rule) and int(key) == (index + index // 200) % 200,
              "kernel readback mismatch")
    check(not expected, "missing version")


if __name__ == "__main__":
    print("run,target_hz,verified,measured_hz,median_ms,p95_ms,max_ms,within_slot")
    operator("a")
    operator("b")
    tables(operator("c"))
