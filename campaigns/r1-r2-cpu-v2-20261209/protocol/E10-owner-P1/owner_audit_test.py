"""Private replay of P1 CPU snapshots with the exact archived N10 base.

No physical observation is inferred. The continuity harness adds *simulated*
readiness metadata only in memory to exercise the positive receipt parser.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from owner_stack import prepare


def require(ok):
    if not ok:
        raise AssertionError("owner audit validation failed")


def reject(fn, *args):
    try:
        fn(*args)
    except (KeyError, ValueError, InvalidSignature):
        return
    raise AssertionError("unverified input accepted")


def replay(gate, continuity, snapshots):
    reasons = ["Approved", "Approved", "VMReferenceMismatch", "GPUReferenceMismatch",
               "GPUProofMissing", "VMProofMissing"]
    a = gate.audit
    for case, reason in enumerate(reasons, 2):
        sample = snapshots / str(case)
        data = a.load((sample/"agent-input.json").read_bytes())
        policy = data["Policy"]
        status = a.load((sample/"agent-result.json").read_bytes())["attestation"]
        policy["status"] = dict(attestation=status)
        authority, key = data["VerifierKey"], data["DecisionKey"]
        raw = a.wire(data["Permit"])
        b = data["Permit"]["Body"]
        now = b["Issued"]
        leaf = b["Leaf"]
        token = data["Decision"]["metadata"]["annotations"]["ai.sovereign.io/placement-token"].encode()
        pin = dict(leaf=leaf, agent=data["ExpectedAgent"], decision=policy["spec"]["placementDecisionRef"],
                   target=policy["spec"]["targetRef"])
        args = (a, raw, authority, policy, token, key, pin, now)
        require(gate.check_status(*args) == status and status["reason"] == reason)
        reject(gate.check_status, *args, "0"*64)
        reject(gate.check_status, *args[:-1], b["Expires"])
        changed = copy.deepcopy(policy)
        changed["status"]["attestation"]["allowed"] = not status["allowed"]
        reject(gate.check_status, a, raw, authority, changed, token, key, pin, now)
        changed = copy.deepcopy(policy)
        changed["spec"]["derivation"]["derivationVersion"] = "runtime-guard-policy-derivation/nvidia-v1"
        reject(gate.check_status, a, raw, authority, changed, token, key, pin, now)
        wrong = a.load(raw)
        wrong["Body"]["OwnerVerdict"]["Recipient"] = "0"*64
        reject(gate.check_status, a, a.wire(wrong), *args[2:])
        # Even a valid fresh signature cannot conceal a stale upstream policy hash.
        signer = ed25519.Ed25519PrivateKey.generate()
        public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        for field in ("policy_hash", "owner_requirements"):
            altered = a.load(token)
            if field == "policy_hash":
                altered["payload"][field] = "0"*64
            else:
                del altered["payload"][field]
            altered["signature"] = signer.sign(a.wire(altered["payload"])).hex()
            reject(a.verify, a.wire(altered), policy["spec"], public, pin, now)
        if case in (2, 3):
            # Synthetic cluster state only. The original validator requires
            # this complete status before continuity can issue any receipt.
            policy["status"].update(appliedNodeName=leaf["Node"], appliedPolicyGeneration=leaf["Generation"],
                                    conditions=[dict(type="EnforcementReady", status="True",
                                                     observedGeneration=leaf["Generation"])],
                                    appliedCgroupIDs=[str(leaf["Cgroup"])], evidenceMode="real",
                                    decision="active", verificationStatus="Verified")
            ctx = dict(session=b["Session"], boot=b["Boot"], pid=b["PID"], container_id=b["Container"],
                       binding_hash=b["Binding"], attestation_hash=b["Evidence"], admission=pin,
                       decision_key=key, owner_assignment_key=authority, owner_recipient=b["OwnerVerdict"]["Recipient"])
            body = dict(context=ctx, policy=policy, token=token.decode(), paths=policy["spec"]["deviceAccess"]["allowedDevicePaths"])
            observed = dict(pid=b["PID"], boot=b["Boot"], session=b["Session"], container_id=b["Container"],
                            container_name=b["Name"], leaf=leaf["Cgroup"])
            proof = {k: b[k] for k in ("Binding", "Challenge", "Evidence", "Session", "KeyName")}
            proof["Assignment"] = leaf["AssignmentSHA256"]
            binding = continuity.correlate(raw, authority, observed, pin, key, proof, body, now)
            require(binding["permit_sha256"] == hashlib.sha256(raw).hexdigest())
            require(gate.check_receipt(a, body, ctx, now) == status)
            reject(gate.check_receipt, a, body, dict(ctx, container_id="0"*64), now)
            reject(gate.check_receipt, a, body, dict(ctx, owner_assignment_key="0"*64), now)
        else:
            # Software test key checks denial formatting only.
            k = ec.generate_private_key(ec.SECP256R1())
            point = k.public_key().public_bytes(serialization.Encoding.X962,
                                                serialization.PublicFormat.UncompressedPoint).hex()
            decision = dict(Attestation=status, Issued=now, Node=leaf["Node"], KeyName=b["KeyName"])
            msg = b"RuntimeGuard/owner-denial/v1\0" + a.wire(decision)
            sig = utils.decode_dss_signature(k.sign(msg, ec.ECDSA(hashes.SHA256())))
            receipt = a.wire(dict(Body=decision, Signature="".join("%064x" % v for v in sig)))
            denial = (receipt, status, point, leaf["Node"], b["KeyName"], now)
            require(gate.check_denial(*denial) == decision)
            reject(gate.check_denial, receipt, dict(status, allowed=True), *denial[2:])
            reject(gate.check_denial, *denial[:-1], now+16)
        print("CPU-REPLAY", case, reason)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True, help="frozen N10 verified/ root")
    parser.add_argument("--snapshots", type=Path, required=True, help="CPU rehearsal root")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        ctrl = Path(work)/"controller"
        guest = Path(work)/"guest"
        digest = prepare(args.source, ctrl, guest)
        sys.path.insert(0, str(ctrl/"H100-R5-20261217"))
        import continuity
        import preflight
        import audit
        require(preflight.manifest() == digest)
        require(audit.PROFILE != preflight.audit.PROFILE == preflight.P1_PROFILE)
        require(all((guest/f.relative_to(ctrl)).read_bytes() == f.read_bytes()
                    for f in ctrl.rglob("*") if f.is_file() and f.suffix != ".pyc"))
        replay(preflight, continuity, args.snapshots)
        print("stack_sha256", digest)


if __name__ == "__main__":
    main()
