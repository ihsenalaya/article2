"""Private reproduction of the post-P8 review. No cloud API or claim of current freshness."""
import argparse
import copy
from pathlib import Path
from unittest.mock import patch

import attestation as att
import attestation_replay as history
from enrollment_review import NRAS_INTERMEDIATE, PARENT, original, review, signer
from owner import check, digest, freeze, read, save, sha


HERE = Path(__file__).resolve().parent
RESULTS = HERE.parents[1]/"experiments/HCPU/E10-owner-P1"
SOURCES = ("enrollment_snapshot.go","enrollment_review.py","enrollment_replay.py",
           "enrollment_test.py","attestation.py","owner.py","rehearsal.py","transit.py")


def issuer_origin(state, parent):
    slot, public = next(history.archive(state/"e10-n10",history.N10/"acquisition.json"))
    entry = public["attestations"][0]
    jwks = slot/"nras/jwks.json"
    check(sha(jwks.read_bytes()) == entry["jwks_sha256"] and att.owner_pins(slot) == parent,
          "historical anchor mismatch")
    v = read(slot/"verifier")
    used = signer(v,read(jwks),read(slot/"expected")["Issued"])
    check(parent["signers"][v["KeyID"]] == used[v["KeyID"]], "unrecognized pilot key")
    return dict(pilot_jwks_sha256=entry["jwks_sha256"], n10_receipt_sha256=history.RECEIPT_SHA256,
                nras_intermediate_sha256=NRAS_INTERMEDIATE)


def evaluate(state, root, executable):
    _, parent, previous = original(root)
    origin = issuer_origin(state,parent)
    observations = {}
    for key in ("N10","P4","P6","P8"):
        pins, facts = review(state/("e10-"+key.lower()),parent,executable)
        if key != "N10":
            name = "P4-incident.json" if key == "P4" else key+"-session.json"
            receipts = read(RESULTS/name)["diagnostics"]
            for row in facts["diagnostics"]:
                check(row["receipt_sha256"] == receipts[row["arm"]]["receipt_sha256"], "receipt drift")
        observed = att.references(pins)
        trial_plan = freeze(observed,previous["principals"])
        check(trial_plan["workload"] == previous["workload"] and trial_plan["rego"] == previous["rego"]
              and trial_plan["cases"]["2"] == previous["cases"]["2"], "changed control")
        for idx, case in trial_plan["cases"].items():
            changed = {k for k in case if case[k] != previous["cases"][idx][k]}
            check(changed == ({"gpu_ueid_sha256"} if key != "N10" and idx != "2" else set()),
                  "unexpected reference change")
        observations[key] = facts
    report = dict(parent=PARENT,scope="historical diagnostic replay",offline=True,
                  historical_only=True, formal_observations=0, new_reservations=0, enrollment_approved=False,
                  may_release=False, fresh_revocation_check=False, issuer=origin, sessions=observations,
                  sources={n:sha((HERE/n).read_bytes()) for n in SOURCES})
    return report, observed


def exercise_refs(tools, output, refs):
    """Use ephemeral CPU principals. The archived reference values are test inputs only."""
    import rehearsal
    with patch.object(rehearsal,"SIM",copy.deepcopy(refs)):
        rehearsal.exercise(tools,output)
    rehearsal_result = read(output/"summary.json")
    frozen = read(output/"frozen.json")
    check(frozen == freeze(refs,frozen["principals"]), "CPU policy changed")
    rows = rehearsal_result["rows"]
    check(len(rows) == 7 and len(rehearsal_result["agent_checks"]) == 17, "incomplete CPU suite")
    return dict(scope="CPU simulation with P8 diagnostic reference values",
                formal_observations=0, physical_evidence=False, ephemeral_principals=True,
                summary_sha256=sha((output/"summary.json").read_bytes()),
                tools={k:sha((tools/k).read_bytes()) for k in
                       ("opa","bao","bin/agent-owner-check","bin/owner-policy","bin/gpu-decision","bin/rg-observer")},
                extra_checks=sorted(rehearsal_result["agent_checks"]),
                cases=[dict(case=r["case"],opa_allowed=r["opa"]["allow"],signed_D=r["signed_D"],
                            verified_D_to_P=r["verified_D_to_P"],observed=r["observed"],
                            simulated_starts=r["child_observer"]["exec_count"]) for r in rows])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("state","formal_p1","checker","private_output"):
        cli.add_argument(name,type=Path)
    cli.add_argument("--cpu-tools",type=Path)
    args = cli.parse_args()
    args.private_output.mkdir(mode=0o700,exist_ok=False)
    report, refs = evaluate(args.state,args.formal_p1,args.checker.resolve(strict=True))
    save(args.private_output/"review.json",report)
    if args.cpu_tools:
        cpu = exercise_refs(args.cpu_tools,args.private_output/"rehearsal",refs)
        save(args.private_output/"cpu.json",cpu)
