"""Offline diagnostic only. Use immutable QCPU evidence and temporary policy copies."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

campaign = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(campaign / "scripts"))
from appraise_evidence import read_journal, verify


def check(worker, tool, work):
    base = campaign / "qcpu/cloud/records/run-02" / worker
    _, source = next((i, r) for i, r in read_journal(base / "verdicts.jsonl")
                     if r.get("status") == "appraised" and r["verdict"]["valid"])
    def read(name, line):
        return next(r["object"] for i, r in read_journal(base / name) if i == line)
    evidence = read("evidence.jsonl", source["evidence_line"])
    policy = read("policy.jsonl", source["matching_policy_line"])
    key = (base / "public.hex").read_text().strip()
    now = source["verification_started_unix_ns"] // 10**9
    for field, expected in (("baseline", []), ("decisionHash", ["decision-hash"]),
                            ("policyHash", ["policy-hash"]), ("generation", ["policy-generation"])):
        test = deepcopy(policy)
        if field == "generation":
            test["metadata"]["generation"] += 1
        elif field != "baseline":
            hashes = test["spec"]["derivation"]
            value = hashes[field]
            hashes[field] = ("1" if value[0] == "0" else "0") + value[1:]
        verdict, code, error = verify(tool, key, work, evidence, test, now)
        if verdict is None:
            raise RuntimeError(error)
        checks = {c["name"]: c["passed"] for c in verdict["checks"]}
        failed = sorted(name for name, ok in checks.items() if not ok)
        print(json.dumps(dict(worker=worker, field=field, evidence_line=source["evidence_line"],
                              policy_line=source["matching_policy_line"], now_unix=now,
                              generation=test["metadata"]["generation"], exit_code=code,
                              signature=checks["signature"], failed=failed)))
        if (failed != expected or not checks["signature"] or verdict["valid"] != (not expected)
                or (code == 0) != (not expected)
                or not {"decision-hash", "policy-hash", "policy-generation"} <= checks.keys()):
            raise RuntimeError(f"Unexpected result for {field}: {checks}")


if __name__ == "__main__":
    tool = Path(sys.argv[1]).resolve()
    digest = sha256(tool.read_bytes()).hexdigest()
    if f"{digest}  images/verify-evidence" not in (campaign / "qcpu/local/binaries.sha256").read_text().splitlines():
        raise ValueError("Unexpected verifier digest")
    with tempfile.TemporaryDirectory() as work:
        for suffix in ("a", "b"):
            check("runtimeguard-worker-" + suffix, tool, Path(work))
