"""Disposable P1 adapter test with D10 held identities and local OPA/Transit.

This imports no live controller or lease. The API server and the component
observations are simulated. The D10 mappings are read-only fixtures. A fresh
temporary owner freeze, separate identities, signing service, signing key
and request journal are used on every invocation. No production credential
or campaign ledger is consulted. No workload, KBS or hardware is started.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shlex
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import attempt
from attestation import challenge, permit_verdict, references
import campaign
from owner import check, digest, read, run, save, sha, wire
import owner_audit_test
import owner_stack
import p1_adapter
from rehearsal import apply, envelope, EXPECTED, fresh, public
from transit import transit


def write(path, value):
    with path.open("xb") as stream:
        stream.write(value if type(value) is bytes else wire(value, True))


class DryAPI:
    """Recognize exactly one creation and one status change. Never execute a shell."""
    def __init__(self, path, tools, public_key, agent, pod, node):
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
            metadata=dict(uid=str(uuid.uuid4()), name="p-"+self.name, namespace="rg-h0",
                          generation=1, ownerReferences=[dict(kind=self.created["kind"],
                          name="d-"+self.name, uid=self.created["metadata"]["uid"], controller=True)]),
            spec=spec)
        return b""

    def kub(self, command, timeout):
        check(timeout == 5, "unexpected API timeout")
        return self.sh("k3s kubectl " + command)


def exercise(root, state, case, archive, principal_key, api_call, refs, gate, policy, guard):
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
    api = DryAPI(w, tools, principal_key, agent, record["pod"], m["Node"])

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
    now = int(time.time())
    session_ctx = dict(ID=session, Nonce=fresh(), Decision=trace["decisionHash"],
        Policy=trace["policyHash"], Node=m["Node"], UID=m["UID"], Cgroup=m["Cgroup"],
        Generation=1, KeyName="000b"+fresh(), Recipient=fresh(), GPU=m["GPU"],
        Assignment=allocation, Image=m["Image"], Model=m["Model"])
    nonce = challenge(session_ctx)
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
    local = dict(common, Node=m["Node"], UID=m["UID"], Cgroup=m["Cgroup"], Generation=1,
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
    policy_status = dict(attestation=observed["attestation"], conditions=[dict(
        type="EnforcementReady", status="True" if positive else "False", observedGeneration=1)])
    if positive:
        policy_status.update(appliedNodeName=m["Node"], appliedPolicyGeneration=1,
            appliedCgroupIDs=[m["Cgroup"]], evidenceMode="real", decision="active", verificationStatus="Verified")
    api.policy["status"] = policy_status
    if positive:
        verdict = attempt.verify_policy(fake, w, record, pin)
    else:
        verdict = attempt._projection(fake, w, record, pin, False)
    check(verdict == observed["attestation"], "signed permit to status")
    return dict(case=case, expected=EXPECTED[str(case)], observed=verdict["reason"],
                allowed=verdict["allowed"], opa_id=read(w/"owner/opa.json")["decision_id"])


def run_test(work, state, private):
    # These are executable paths only. No campaign principal, reservation
    # or live owner directory is shared with the adapter under test.
    tools = work/"bin"
    tools.mkdir(mode=0o700)
    for x in ("gpu-decision", "owner-policy", "agent-owner-check"):
        (tools/x).symlink_to(private/"bin"/x)
    opa = work/"opa"
    opa.symlink_to(private/"opa")
    d10 = state/"e10-d10"
    pilot = state/"e10-n10"
    source = pilot/read(pilot/"N10-Q-violation-01.verified")["folder"]
    check(sha((source/"bundle").read_bytes()) ==
          "868f677b84fa93008099c0cd4e8a47be7d830d8f45c84a4b9c542073551fd507", "baseline")
    fake_freeze = work/"formal-p1"
    campaign.prepare(opa, fake_freeze, source)
    refs = references(read(fake_freeze/"anchors.json"))
    token = digest(read(fake_freeze/"freeze.json"))
    check(token != p1_adapter.FROZEN, "development only")
    base = state/"e10-d10-build/out/controller"
    stack = owner_stack.prepare(base/"verified", work/"controller", work/"guest")
    sys.path[:0] = [str(work/"controller/H100-R5-20261217"), str(base)]
    import continuity
    import preflight
    import h0profile
    import guard6
    check(preflight.manifest() == stack, "controller pin")
    controller = work/"local"
    controller.mkdir(mode=0o700)
    guide = read(d10/"guest-identity")
    save(controller/"guest-identity", {k:guide[k] for k in ("python","tools","devices")})
    image = {"agent":{"image":"runtimeguard.invalid/development@sha256:"+sha((tools/"agent-owner-check").read_bytes())}}
    save(controller/"images.json", image)
    save(controller/"controllers-owner.json", image)
    save(controller/"bao-connection", dict(socket="disposable", token="unused"))
    ids = ["D3-F-valid-06-R1"] + [f"D3-F-valid-{i:02}" for i in range(7,11)] + ["D4-F-revoke-01"]
    rows = []
    with transit(private/"bao") as (api, public_key), \
         patch.dict(os.environ, RG_P1_PRIVATE=str(work)), patch.object(p1_adapter, "FROZEN", token):
        write(controller/"decision.pub", public_key.encode())
        for case, name in enumerate(ids, 2):
            archive = d10/read(d10/(name+".verified"))["folder"]
            check(archive.parent == d10 and archive.resolve() == archive, "archive path")
            rows.append(exercise(work, state, case, archive, public_key, api, refs, preflight, h0profile, guard6))
    check(len(set(row.pop("opa_id") for row in rows)) == len(list((fake_freeze/"used").iterdir())) == 6,
          "request uniqueness")
    owner_audit_test.replay(preflight, continuity, work)
    return dict(cpu_development=True, formal_attempts=0, live_OPA=6, live_Transit=6,
                api_simulated=True, observations_simulated=True, hardware=False, oci_deployed=False,
                continuity_replayed=2, reasons=rows, stack_sha256=stack)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("state", type=Path)
    cli.add_argument("tools", type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="p1-adapter-") as name:
        summary = run_test(Path(name),args.state.absolute(),args.tools.absolute())
    print(json.dumps(summary,sort_keys=True))
