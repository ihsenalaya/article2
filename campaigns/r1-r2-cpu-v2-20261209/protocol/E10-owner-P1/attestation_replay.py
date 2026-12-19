"""Replay N10 component evidence with no H100 or network client.

The pinned public receipt maps the private pilot and ten historical attempts
to exact bundle, transcript, challenge and NRAS key-set commitments. The
semantic exercise at the end is a development check. No new P1 authorization,
fresh enrollment, inferred workload outcome or key release is claimed.
"""
import argparse
import json
from pathlib import Path
from unittest.mock import patch

from attestation import (
    AcquisitionError, FAMILIES, MAP_ORDER, SESSION_ORDER, TPM_ORDER, assess,
    challenge, fixed, load_source, need, obj, owner_pins, permit_verdict,
    present, raw, references, sha, wire,
)


N10 = Path(__file__).resolve().parents[2] / "experiments/HCPU/E10-network-20261219-N10"
RECEIPT_SHA256 = "a25f0bfbcd44fd6d19aa32b9763c723c941bde0e447ab7f8b017c87b2b2c5f5a"
SLOTS = ["N10-Q-violation-01"] + [f"D1-F-violation-{i:02}" for i in range(1, 11)]
EXPECT = ["not_assessed", "both_valid", "both_match", "vm_mismatch",
          "gpu_mismatch", "gpu_absent", "vm_absent"]


def archive(root, receipt):
    need(sha(raw(receipt)) == RECEIPT_SHA256)
    public = obj(receipt)
    need(public["session"] == "E10-N10" and public["verified"] == 10)
    need(all(public[k] is True for k in ("closed", "offline_review_complete", "released")))
    rows = public["observations"]
    need([row["id"] for row in rows] == SLOTS)
    seen = set()
    for i, row in enumerate(rows):
        meta = obj(root / (row["id"] + ".verified"))
        need(meta["slot"] == row["id"] and row["excluded"] is (i == 0) and
             meta["pilot"] is row["excluded"])
        name = meta["folder"]
        need(name == Path(name).name and name.startswith("vllm-") and name not in seen)
        seen.add(name)
        yield root / name, row["hardware"]


def transcript(folder, public, hw, mapping, initial, pins):
    env = obj(folder / "expected")
    verifier = env["Verifier"]
    need(verifier == obj(folder / "verifier") and env["Mapping"] == mapping)
    need(0 < env["Expires"] - env["Issued"] <= 15)
    ctx = fixed(verifier["Session"], SESSION_ORDER)
    need(ctx == dict(initial, Nonce=ctx["Nonce"]))
    need(all(ctx[k] == mapping[k] for k in ("UID", "Node", "Cgroup", "Image", "GPU", "Model")))
    need(ctx["Assignment"] == hw["assignment"] == sha(wire(mapping)))
    need(sha(ctx["GPU"].encode()) == hw["gpu"])
    need(mapping["VM"] == verifier["VM"] == pins["vm"]["VM"])
    need(mapping["UEID"] == verifier["UEID"] == pins["gpu"]["UEID"])
    need(ctx["KeyName"] == pins["t_name"])
    need(sha(raw(folder/"nras/jwks.json")) == public["jwks_sha256"])
    need(public["ueid_commitment"] == references(pins)["gpu_ueid_sha256"])
    nonce = challenge(ctx)
    need(sha(bytes.fromhex(nonce)) == public["challenge_commitment"])
    need(sha(raw(folder / "bundle")) == public["verified_bundle_sha256"])
    bundle = obj(folder / "bundle")
    need(sha(bundle["DeviceToken"].encode()) == public["gpu_token_sha256"])
    need(sha(bundle["OverallToken"].encode()) == public["overall_token_sha256"])
    cpu = sha(wire([bundle["HCL"], bundle["VCEK"]]))
    gpu = sha(wire([bundle["OverallToken"], bundle["DeviceToken"]]))
    need(cpu == public["cpu_evidence_sha256"])
    body = dict(Domain="RuntimeGuard/T-binding/v1", Session=ctx,
                TPM=fixed(bundle["TPM"], TPM_ORDER), CPU=cpu, GPU=gpu,
                Request=fixed(verifier["Request"], "Lot Sequence Nonce"))
    record = dict(Assignment=ctx["Assignment"], Binding=sha(wire(body)), Challenge=nonce,
                  Evidence=public["verified_bundle_sha256"], KeyName=ctx["KeyName"],
                  Session=ctx["ID"], hardware_verified=False, may_release=False)
    need(record == obj(folder / "external"))
    need(sha(wire(record, canon=True)) == public["transcript_sha256"])
    stamp = env["Issued"]
    return dict(pins=pins, session=ctx, issued_at=stamp, now=stamp, max_age=50)


def evaluate(subset, context):
    # Fail the check if the component verifier tries to read a private file.
    with patch("attestation.raw", side_effect=AssertionError("unexpected evidence access")), \
         patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
         patch("pathlib.Path.open", side_effect=AssertionError("unexpected path access")):
        result = assess(subset, **context)
    verdict = permit_verdict(result, context["session"])
    for family in FAMILIES:
        observation = result[family]
        part = verdict[family.upper()]
        if observation["state"] == "valid":
            need(part["EvidenceSHA256"] == sha(subset[family]))
        else:
            need(part == {"State": observation["state"]})
    return result


def compare(number, result, refs):
    if number == 2:
        need(all(result[f]["state"] == "valid" for f in FAMILIES))
        return "both_valid"
    for family, field in (("vm", "vm_pcr_sha256"), ("gpu", "gpu_ueid_sha256")):
        obs = result[family]
        if obs["state"] != "valid":
            return family + "_" + obs["state"]
        if obs["measurement_sha256"] != refs[field]:
            return family + "_mismatch"
    return "both_match"


def exercise(number, source, context):
    # Only the model reference changes. The independent platform pins are fixed.
    refs = references(context["pins"]) if number > 2 else {}
    if number == 4:
        refs["vm_pcr_sha256"] = sha(b"RuntimeGuard/R2.14/reference/other-pcr/v1")
    if number == 5:
        refs["gpu_ueid_sha256"] = sha(b"RuntimeGuard/R2.14/reference/other-ueid/v1")
    omitted = {6: "gpu", 7: "vm"}.get(number)
    selected, manifest = present(source, omitted)
    obs = evaluate(selected, context)
    for family in FAMILIES:
        need(obs[family]["state"] == ("absent" if family == omitted else "valid"))
    effect = compare(number, obs, refs)
    need(effect == EXPECT[number - 1])
    return dict(case=number, expected=EXPECT[number - 1], observed=effect,
                challenge_commitment=sha(bytes.fromhex(obs["challenge"])),
                manifest=manifest, reference_profile_sha256=sha(wire(refs, canon=True)),
                component_states={f: obs[f]["state"] for f in FAMILIES})


def faults(source, context):
    checked = []

    def check(label, vm, gpu, subset=source, **changes):
        result = evaluate(subset, dict(context, **changes))
        need([result[f]["state"] for f in FAMILIES] == [vm, gpu])
        checked.append(label)

    check("expiry_boundary", "expired", "expired", now=context["issued_at"] + 50)
    check("future_issue", "invalid", "invalid", now=context["issued_at"] - 1)
    for key in ("ID", "Nonce", "UID", "Cgroup", "Decision", "Policy", "Assignment",
                "Generation", "Recipient", "KeyName", "Image", "Model"):
        changed = context["session"].copy()
        old = changed[key]
        changed[key] = (old + 1 if type(old) is int else
                        old[:-1] + ("1" if old[-1] != "1" else "2"))
        check("wrong_" + key, "invalid", "invalid", session=changed)
    for i, family in enumerate(FAMILIES):
        def defect(name, state, value):
            expect = ["valid", "valid"]
            expect[i] = state
            check(family + "_" + name, *expect, dict(source, **{family: value}))
        defect("collection_error", "acquisition_error", None)
        defect("truncated", "invalid", source[family][:-1])
        defect("duplicate_field", "invalid", b'{"a":1,"a":2}')
        try:
            present({family: source[family]}, omit=family)
        except AcquisitionError:
            checked.append(family + "_incomplete_source")
        else:
            raise AssertionError("incomplete acquisition accepted")
    return checked


def replay(root, receipt):
    entries = list(archive(root, receipt))
    pins = owner_pins(entries[0][0])
    refs = references(pins)
    trials = [dict(case=1, expected=EXPECT[0], observed=EXPECT[0],
                   reason="OPA denial is evaluated separately before hardware evidence")]
    faults_checked = []
    nonces = set()
    count = []
    for i, (folder, hw) in enumerate(entries):
        mapping = fixed(obj(folder / "mapping"), MAP_ORDER)
        initial = obj(folder / "verifier")["Session"]
        folders = [folder, *sorted(folder.glob("reattest-*")), folder / "postflight"]
        attestations = hw["attestations"]
        need(len(folders) == len(attestations))
        for d, info in zip(folders, attestations):
            phase = "initial" if d == folder else "postflight" if d == folders[-1] else "reattest"
            need(info["phase"] == phase and info["challenge_commitment"] not in nonces)
            nonces.add(info["challenge_commitment"])
            context = transcript(d, info, hw, mapping, initial, pins)
            source = load_source(d)
            result = evaluate(source, context)
            need(compare(3, result, refs) == "both_match")
            for missing in FAMILIES:
                subset, _ = present(source, missing)
                partial = evaluate(subset, context)
                need(partial[missing] == {"state": "absent"})
                other = "vm" if missing == "gpu" else "gpu"
                need(partial[other] == result[other])
            if d == folder and 1 <= i <= 6:
                trials.append(exercise(i + 1, source, context))
            if d == folder and i == 1:
                faults_checked = faults(source, context)
        count.append(len(folders))
    need(len(trials) == 7 and count == [6] + [4] * 10 and len(nonces) == 46)
    return dict(scope="N10 historical component replay at receipt, P1 development only",
                formal_P1_attempts=0, receipt_sha256=RECEIPT_SHA256,
                live_issuer_revocation_checked=False, historical_pilot_components=count[0],
                historical_formal_pairs=sum(count[1:]), complete_pairs=len(nonces),
                vm_only=len(nonces), gpu_only=len(nonces), fault_checks=faults_checked,
                cases=trials)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--receipt", type=Path, default=N10 / "acquisition.json")
    args = cli.parse_args()
    print(json.dumps(replay(args.archive.absolute(), args.receipt.absolute()),
                     indent=2, sort_keys=True))
