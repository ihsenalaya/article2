"""Offline checks for two extensions of the enriched P1 control. No cluster I/O."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
P1 = HERE.with_name("E10-owner-P1")
ROOT = HERE.parents[1] / "experiments" / "HCPU"
HISTORY = ROOT / P1.name
REPORTS = ROOT / HERE.name
sys.path.insert(0, str(P1))
import owner
from owner import check, digest, read, sha, wire

SOURCE = "6c25680cb6b79bfa2735350626e75a556ee8a453"
SESSION = "5b8da49d28fb11a2a82c1dce5e12fb407951648f831e24ff01309a10ae1524ef"
EXTENSIONS = ("P1-A", "P1-B")


def require_enriched(plan):
    policy = plan["cases"]["3"]
    check(policy["profile"] == "enriched" and policy["require_vm"] is True and
          policy["require_gpu"] is True and policy["max_age_seconds"] == 50,
          "P1 case 3 profile required")
    check(policy == plan["cases"]["1"] == owner.requirements(3, policy),
          "case 1 and case 3 must share enriched requirements")
    check(plan["workload"] == read(P1/"workload.json") and
          plan["rego"] == sha((P1/"launch.rego").read_bytes()), "P1 workload or policy drift")
    return policy


def baseline():
    session_path = HISTORY/"P9-session.json"
    check(sha(session_path.read_bytes()) == SESSION, "wrong historical session")
    session = read(session_path)
    for name, field in (("P9-enrollment", "enrollment"), ("P9-summary", "summary"),
                        ("results", "index")):
        check(sha((HISTORY/(name+".json")).read_bytes()) == session[field+"_sha256"],
              "parent commitment "+name)
    case = read(HISTORY/"results.json")["3"]
    att = session["attempts"][1]
    row = read(HISTORY/"03/review.json")
    timing = read(HISTORY/"03/timing.json")
    enrollment = read(HISTORY/"P9-enrollment.json")
    plan = owner.freeze(enrollment["references"], read(HISTORY/"plan.json")["principals"])
    policy = require_enriched(plan)
    check(digest(plan) == enrollment["owner_sha256"] and
          enrollment["freeze_sha256"] == timing["freeze_sha256"], "owner registration")
    check(sha((HISTORY/"03/review.json").read_bytes()) == case["sha256"] == att["review_sha256"]
          and sha((HISTORY/"03/timing.json").read_bytes()) == case["timing_sha256"] ==
          att["timing_sha256"], "case 3 receipts")
    check(row["case"] == timing["case"] == att["case"] == 3 and
          case["attempt"] == row["attempt"] == timing["attempt"] == att["attempt"]
          and att["signed_D_verified"] is att["derived_P_verified"] is True and
          row["exec_observed"] is row["allowed"] is True and row["profile"] == "enriched"
          and row["reason"] == case["observed"] == "Approved" and row["observer_dropped"] == 0,
          "enriched historical control")
    check(row["vm"]["state"] == row["gpu"]["state"] == "valid" and
          row["vm"]["referenceSHA256"] == policy["vm_pcr_sha256"] and
          row["gpu"]["referenceSHA256"] == policy["gpu_ueid_sha256"], "enrolled pair")
    data = dict(subject="model-owner", workload=plan["workload"], constraints=policy)
    revision = digest(dict(rego=plan["rego"], data=data))
    opa = row["opa"]
    check(opa["rego_revision"] == revision and opa["rego_sha256"] == plan["rego"] and
          opa["allow"] is True and opa["response_sha256"] == digest(dict(
              decision_id=opa["decision_id"], allow=True, policy_revision=revision, requirements=policy)),
          "P1 OPA commitment")
    return plan, row, dict(study=P1.name, source=SOURCE, case=3, reservation="P9",
        historical_attempt=row["attempt"], review_sha256=case["sha256"], session_sha256=SESSION,
        owner_sha256=digest(plan), workload_sha256=digest(plan["workload"]),
        requirements_sha256=digest(policy), rego_revision=revision,
        rego_sha256=plan["rego"], historical_policy_hash=row["policy_hash"],
        historical_decision_hash=row["decision_hash"], historical_generation=att["generation"])


def check_launch(opa):
    """Use the original signed request and OPA path with disposable CPU identities."""
    check(sha(opa.read_bytes()) == read(HISTORY/"freeze.json")["pins"]["opa"], "OPA binary")
    ref, _, meta = baseline()
    keys = {role: Ed25519PrivateKey.generate() for role in ("model-owner", "reader")}
    principals = {key.public_key().public_bytes_raw().hex():role for role,key in keys.items()}
    plan = owner.freeze(ref["cases"]["3"], principals)
    check(require_enriched(plan) == require_enriched(ref) and plan["cases"] == ref["cases"],
          "development profiles")
    import time
    results = []
    with tempfile.TemporaryDirectory(prefix="p1-enriched-") as tmp:
        seen = Path(tmp)/"seen"
        seen.mkdir()
        for i, (role, n) in enumerate((("model-owner", 3), ("reader", 1), ("model-owner", 3))):
            folder = Path(tmp)/str(i)
            folder.mkdir()
            trial = "cpu-extension-"+str(i)
            signed = owner.request(keys[role], trial, plan["workload"], int(time.time()))
            projection = owner.authorize(opa, plan, digest(plan), n, trial, signed, folder, seen)
            resp = read(folder/"opa.json")
            check(resp["rego_revision"] == meta["rego_revision"] and
                  resp["allow"] is (n == 3) and (projection is not None) == (n == 3),
                  "independent launch decision")
            if projection is not None:
                check(all(projection[k] == v for k,v in ref["cases"]["3"].items()),
                      "enriched OPA projection")
            results.append(dict(parent_case=n, role=role, expected=(n == 3), observed=resp["allow"]))
        check(len(list(seen.iterdir())) == len(results), "unique launch requests")
    return dict(scope="CPU only, new P1 launch requests", real_opa=True,
                disposable_principals=True, requests=results, role_controls_only=True)


def report(meta, observations, launches):
    return dict(baseline=meta, archived_controls=observations, cpu=launches,
                extension_endpoints={
                    "P1-A":dict(api_write_decision=None, effective_change=None),
                    "P1-B":dict(additional_action_decision=None, additional_process_observed=None)},
                new_hardware_trials=0, new_hardware_reservations=0, status="preparation_only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opa", required=True, type=Path)
    args = parser.parse_args()
    from observations import check_controls
    plan, row, meta = baseline()
    saved = read(REPORTS/"preparation.json")
    check_controls(saved["archived_controls"], plan, row, meta)
    result = report(meta, saved["archived_controls"], check_launch(args.opa.resolve()))
    check(wire(saved) == wire(result), "published preparation differs from local replay")
    manifest = read(REPORTS/"manifest.json")
    check(manifest == {name:sha((HERE/name).read_bytes()) for name in
          ("PROTOCOL.md","prepare.py","observations.py","test_extensions.py")} |
          {"preparation.json":sha((REPORTS/"preparation.json").read_bytes())}, "file commitments")
    print("P1 case 3 enriched | P1-A and P1-B share one baseline | 3 CPU OPA controls"
          " | 0 new H100 trials | both endpoints unmeasured")


if __name__ == "__main__":
    main()
