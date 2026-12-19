"""P7 adapter fixture. Run via adapter_bundle_p7_test.py, which loads the
checked controller before importing this helper. The API, Pod, observations
and status are synthetic. D has generation one, P has an independent,
positive generation supplied by the test. No live controller is imported.
"""
import copy
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
import json
import sys
import os
from pathlib import Path
import secrets
import shlex
import time
from types import SimpleNamespace
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import attempt
from attestation import challenge, permit_verdict
from owner import check, digest, read, run, save, sha, wire
from owner_audit_test import reject, require
import p1_adapter
from rehearsal import apply, envelope, EXPECTED, fresh, public


def write(path, value):
    with path.open("xb") as stream:
        stream.write(value if type(value) is bytes else wire(value, True))


class DryAPI:
    """Recognize exactly one creation and one status change. Never execute a shell."""
    def __init__(self, path, tools, public_key, agent, pod, node, generation):
        self.generation, self.reads = generation, []
        self.path, self.tools, self.key = path, tools, public_key
        self.agent, self.name, self.node = agent, pod, node
        self.created = self.policy = None

    def sh(self, command, data=None):
        if command == "k3s kubectl create -f -":
            check(self.created is None and data is not None, "repeated create")
            document = json.loads(data)
            meta = document["metadata"]
            check(document["kind"] == "AIPlacementDecision" and meta["name"] == "d-"+self.name
                  and meta["namespace"] == "rg-h0" and "status" not in document, "D identity")
            meta.update(uid=str(uuid.uuid4()), generation=1)
            token = meta["annotations"]["ai.sovereign.io/placement-token"].encode()
            write(self.path/"api-token.json", token)
            self.created = document
            return b""
        get = "k3s kubectl -n rg-h0 get runtimesecuritypolicies -o json"
        if command == get:
            check(self.policy is not None and data is None, "P not yet derived")
            md = self.policy["metadata"]
            self.reads.append((md["uid"], md["generation"], digest(self.policy["spec"])))
            return wire(dict(items=[self.policy]))
        argv = shlex.split(command)
        check(argv[:-1] == ["k3s","kubectl","-n","rg-h0","patch","aiplacementdecision",
              "d-"+self.name,"--subresource=status","--type=merge","-p"] and data is None
              and self.created is not None and self.policy is None, "unexpected API invocation")
        status = json.loads(argv[-1])
        check(status == dict(status=dict(decision="allow", observedGeneration=1, nodeName=self.node)),
              "wrong placement state")
        self.created.update(status)
        # Re-evaluate the exact key and admission token from the simulated API,
        # without reading the controller's derived.json.
        spec = run([self.tools/"owner-policy", "-decision", self.path/"api-token.json",
                    "-public-key-hex", self.key, "-agent-image", self.agent,
                    "-namespace", "rg-h0", "-pod", self.name])
        self.policy = dict(apiVersion=self.created["apiVersion"], kind="RuntimeSecurityPolicy",
            metadata=dict(uid=str(uuid.uuid4()), name="d-"+self.name, namespace="rg-h0",
                          generation=self.generation, ownerReferences=[dict(kind=self.created["kind"],
                          apiVersion=self.created["apiVersion"],
                          name="d-"+self.name, uid=self.created["metadata"]["uid"], controller=True)]),
            spec=spec, status=dict(observedGeneration=self.generation, decision="active",
                verificationStatus="Verified", conditions=[dict(type="Verified", status="True",
                    reason="Verified", message="Synthetic operator state")]))
        return b""

    def kub(self, command, timeout):
        check(timeout == 5, "unexpected API timeout")
        return self.sh("k3s kubectl " + command)


def pin_checks(w, policy, pin, alternate):
    """Exercise the shipped two-read selector without signing a second D."""
    pod = pin["leaf"]["UID"]
    for i in (0, 1):
        check(read(w / f"policy-read-{i:02d}") == dict(matches=[policy]), "missing policy read")
    variants = [
        ("generation", "policy changed during pin"),
        ("uid", "owner changed during reconciliation"),
        ("owner", "owner changed during reconciliation"),
        ("spec", "policy changed during pin"),
        ("removed", "policy disappeared during pin"),
        ("duplicate", "ambiguous owner policy"),
        ("deleted", "owner policy identity"),
        ("zero", "owner policy identity"),
        ("boolean", "owner policy identity"),
    ]
    for mutation, why in variants:
        directory = w / ("cpu-negative-" + mutation)
        directory.mkdir()
        changed = copy.deepcopy(policy)
        metadata = changed["metadata"]
        second = [changed]
        if mutation == "generation":
            metadata["generation"] = alternate
        elif mutation == "uid":
            metadata["uid"] = str(uuid.uuid4())
        elif mutation == "owner":
            metadata["ownerReferences"][0]["uid"] = str(uuid.uuid4())
        elif mutation == "spec":
            changed["spec"]["enforcementMode"] = "audit"
        elif mutation == "removed":
            second = []
        elif mutation == "duplicate":
            second.append(policy)
        elif mutation == "deleted":
            metadata["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        elif mutation == "zero":
            metadata["generation"] = 0
        elif mutation == "boolean":
            metadata["generation"] = True
        answers = iter(([policy], second))

        def read_only(command):
            check(command == "k3s kubectl -n rg-h0 get runtimesecuritypolicies -o json", "API scope")
            return wire(dict(items=next(answers)))

        try:
            p1_adapter.read_policy(SimpleNamespace(sh=read_only, saveb=write), directory,
                                   pod, pin["decision"], policy["spec"])
        except ValueError as exc:
            if str(exc) != why:
                raise
            check(read(directory / "policy-read-01") == dict(matches=second), "second read missing")
        else:
            raise AssertionError("policy mutation accepted: " + mutation)
    return len(variants)


def exercise(root, generation, case, archive, principal_key, api_call, refs, gate, policy, guard):
    m = read(archive/"mapping")
    record = read(archive/"pod-record")
    pod = read(archive/"held-pod")
    check(m["UID"] == record["uid"] == pod["metadata"]["uid"]
          and record["node"] == m["Node"] == pod["spec"]["nodeName"], "held fixture")
    w = root / str(case)
    w.mkdir(mode=0o700)
    slot = f"P1-F-{case:02}"
    session = "cpu-only-" + secrets.token_hex(8)
    reservation = dict(slot=slot, case=case, session=session, freeze=p1_adapter.FROZEN,
                       id="development-" + secrets.token_hex(8))
    controller = root/"local"
    save(controller/(slot+".reserved"), reservation)
    agent = read(controller/"controllers-owner.json")["agent"]["image"]
    tools = root/"bin"
    api = DryAPI(w, tools, principal_key, agent, record["pod"], m["Node"], generation)

    class SocketOnly:
        def __init__(self, name):
            check(name == "disposable", "unexpected connection")
            self.token = None

        def api(self, method, name, request):
            check(self.token == "unused" and method == "POST" and name == "transit/sign/decision",
                  "unexpected operation")
            # The actual scoped credential never leaves the transit context.
            return api_call(method, name, request)

    fake = SimpleNamespace(local=read, p1_case=lambda:case, d=controller, s=controller, session=session,
                           audit=gate.audit, au=SimpleNamespace(gate=gate), policy=policy, g=guard,
                           lab_bao=SimpleNamespace(Transit=SocketOnly), wire=gate.audit.wire,
                           saveb=write, check_guard=lambda:None, sh=api.sh, kub=api.kub,
                           note=lambda *args,**kwargs:None)
    allocation = sha(fake.wire(m))
    with patch.dict(os.environ, RG_E10_CYCLE=slot):
        pin, trace = p1_adapter.decision(fake, w, "vllm", m, allocation, record)
    check(read(w/"owner/opa.json")["allow"] is True, "OPA grant absent")
    check(read(w/"owner/input.json")["placement"] == dict(uid=m["UID"], node=m["Node"],
          assignment_sha256=allocation, container=m["Container"], pod_spec_sha256=m["PodSpecHash"]),
          "OPA placement binding")
    check((w/"token").read_bytes() == (w/"api-token.json").read_bytes(), "signed bytes changed")
    check(trace == api.policy["spec"]["derivation"], "independent derivation")
    reads = len(api.reads)
    check(reads >= 2 and len(set(api.reads)) == 1, "two stable reads of one P required")
    check(read(w/"policy") == api.policy and read(w/"pin") == pin and
          type(pin["leaf"]["Generation"]) is int and pin["leaf"]["Generation"] == generation
          == api.policy["metadata"]["generation"] == api.policy["status"]["observedGeneration"],
          "wrong P pin")
    check(api.created["metadata"]["generation"] == api.created["status"]["observedGeneration"]
          == read(w/"token")["payload"]["decision_version"] == 1, "D version or generation changed")
    alternate = 2 if generation == 1 else 1
    rejected = pin_checks(w, api.policy, pin, alternate)
    now = int(time.time())
    session_ctx = dict(ID=session, Nonce=fresh(), Decision=trace["decisionHash"],
        Policy=trace["policyHash"], Node=m["Node"], UID=m["UID"], Cgroup=m["Cgroup"],
        Generation=generation, KeyName="000b"+fresh(), Recipient=fresh(), GPU=m["GPU"],
        Assignment=allocation, Image=m["Image"], Model=m["Model"])
    nonce = challenge(session_ctx)
    check(nonce != challenge(dict(session_ctx, Generation=alternate)), "challenge ignored P generation")
    result = dict(challenge=nonce)
    for name, field in (("vm","vm_pcr_sha256"), ("gpu","gpu_ueid_sha256")):
        result[name] = dict(state="valid", proof_sha256=digest(["simulated",name,nonce]),
                            measurement_sha256=refs[field], issued=now)
    if case in (6,7):
        result["gpu" if case == 6 else "vm"] = dict(state="absent")
    verifier = Ed25519PrivateKey.generate()
    common = dict(Session=session, Boot=m["Boot"], Container=m["Container"], Name=m["Name"],
                  Binding=digest([nonce,result]), Decision=trace["decisionHash"], Policy=trace["policyHash"],
                  KeyName=session_ctx["KeyName"], Challenge=nonce, PID=m["PID"])
    permit = envelope(verifier, dict(common, Evidence=digest(result), Issued=now, Expires=now+15,
                      Leaf=pin["leaf"], OwnerVerdict=permit_verdict(result,session_ctx)))
    cgroup = int(m["Cgroup"])
    local = dict(common, Node=m["Node"], UID=m["UID"], Cgroup=m["Cgroup"], Generation=generation,
                 LeafID=cgroup, Recipient=session_ctx["Recipient"])
    subject = dict(apiVersion="v1", kind="Pod", metadata=dict(namespace="rg-h0", name=record["pod"], uid=m["UID"]),
                   spec=dict(runtimeClassName="nvidia", nodeName=m["Node"],
                   containers=[dict(name=m["Name"], image=pin["leaf"]["ImageDigest"],
                                    resources=dict(limits={"nvidia.com/gpu":"1"}))]),
                   status=dict(containerStatuses=[dict(name=m["Name"],containerID="containerd://"+m["Container"])]))
    vector = dict(Policy=api.policy, Decision=api.created, Pod=subject, DecisionKey=principal_key,
                  ExpectedAgent=agent, VerifierKey=public(verifier), Permit=permit, Local=local)
    observed = apply(tools, vector, w, "agent")
    positive = case in (2,3)
    check(observed["trusted"] is True and observed["allowed"] is positive and
          observed["attestation"]["reason"] == EXPECTED[str(case)], "agent decision")
    write(w/"permit", permit)
    save(w/"verifier", {"Session":session_ctx})
    fake.ass, fake.pub = verifier, public
    policy_status = copy.deepcopy(api.policy["status"])
    policy_status["attestation"] = observed["attestation"]
    policy_status["conditions"].append(dict(
        type="EnforcementReady", status="True" if positive else "False", observedGeneration=generation))
    if positive:
        policy_status.update(appliedNodeName=m["Node"], appliedPolicyGeneration=generation,
            appliedCgroupIDs=[m["Cgroup"]], evidenceMode="real", decision="active", verificationStatus="Verified")
    api.policy["status"] = policy_status
    if positive:
        verdict = attempt.verify_policy(fake, w, record, pin)
    else:
        verdict = attempt._projection(fake, w, record, pin, False)
    check(verdict == observed["attestation"], "signed permit to status")
    check(verdict["generation"] == generation, "receipt uses the wrong policy generation")
    # Change one input at a time. Even a nominal denial must not be attributed
    # to the owner policy when the authorization input itself is stale.
    wrong = copy.deepcopy(pin)
    wrong["leaf"]["Generation"] = alternate
    reject(gate.check_status, gate.audit, (w/"permit").read_bytes(), public(verifier),
           api.policy, (w/"token").read_bytes(), principal_key, wrong, now)
    for field, reason in (("local", "unconfirmed GPU leaf or TPM pin"),
                          ("policy", "stale or unrelated GPU leaf")):
        mutation = copy.deepcopy(vector)
        if field == "local":
            mutation["Local"]["Generation"] = alternate
        else:
            mutation["Policy"]["metadata"]["generation"] = alternate
        stale = apply(tools, mutation, w, "stale-" + field)
        check(stale["trusted"] is True and stale["allowed"] is False and
              stale["attestation"] is None and stale["reason"] == reason,
              "unattributed rejection of stale " + field)
    return dict(case=case, policy_reads=reads, pin_checks=rejected, policy_generation=generation,
                decision_generation=1, stale_checks=3, expected=EXPECTED[str(case)], observed=verdict["reason"],
                allowed=verdict["allowed"], opa_id=read(w/"owner/opa.json")["decision_id"])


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
        print("CPU-REPLAY", case, reason, file=sys.stderr)
