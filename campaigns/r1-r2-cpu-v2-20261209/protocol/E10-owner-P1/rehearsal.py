"""CPU-only pathways. Fresh real OPA, Ed25519 Transit, derive(D), and agent.
No physical attestation, OCI deployment, GPU, T or data key is claimed here.
"""
import argparse
import copy
import os
import secrets
import subprocess
import time
import uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from owner import (check, digest, wire, save, read, sha, freeze, request, authorize,
                   decode, issue, HERE)
from transit import transit
from attestation import challenge, permit_verdict

NS = "rg-h0"
VERSION = "aiops.imperium.io/v1alpha1"
DOMAIN = b"RuntimeGuard/GPU/assignment/v1\0"
EXPECTED = read(HERE / "cases.json")
SIM = dict(vm_pcr_sha256=sha(b"simulated CPU PCR"), gpu_ueid_sha256=sha(b"simulated GPU UEID"))

def fresh():
    return secrets.token_hex(32)

def public(key):
    return key.public_key().public_bytes_raw().hex()

def envelope(key, body):
    return dict(Body=body, Signature=key.sign(DOMAIN + wire(body, True)).hex())

def snapshot(tools, plan, w, case, grant, api, pub, verifier):
    now = int(time.time())
    pod = "p1-" + secrets.token_hex(6)
    uid = str(uuid.uuid4())
    node = "cpu-rehearsal"
    container = fresh()
    image = plan["workload"]["image"]
    model = plan["workload"]["model_digest"]
    spec = dict(nodeName=node, runtimeClassName="nvidia", containers=[
        dict(name="vllm", image=image, resources=dict(limits={"nvidia.com/gpu":"1"}))])
    subject = dict(apiVersion="v1", kind="Pod", metadata=dict(namespace=NS, name=pod, uid=uid),
                   spec=spec, status=dict(containerStatuses=[dict(name="vllm", containerID="containerd://"+container)]))
    agent = "runtimeguard.invalid/rehearsal@sha256:" + sha((tools/"agent-owner-check").read_bytes())
    gpu = "GPU-11111111-2222-3333-4444-555555555555"
    cgroup = 10000 + case
    alloc = digest([uid, container, cgroup, gpu, node, digest(spec), model, image])
    rules = copy.deepcopy(plan["workload"]["rights"])
    rules["gpu_access_request"]["assignment_sha256"] = alloc
    payload = dict(decision_id="d-"+pod, decision_version=1, decision_epoch=now,
                   decision_nonce=fresh(), pod_uid=uid, pod_spec_hash=digest(spec), image_digest=image,
                   model_digest=model, node_identity=node, gpu_identity=gpu, runtime_class="nvidia",
                   evidence_hash=alloc, issued_at=now-1, expires_at=now+480, **rules)
    token, p = issue(w, tools, api, pub, payload, plan, agent, NS, pod, grant)
    decision = dict(apiVersion=VERSION, kind="AIPlacementDecision",
                    metadata=dict(namespace=NS, name="d-"+pod, generation=1, uid=str(uuid.uuid4()),
                                  annotations={"ai.sovereign.io/placement-token":wire(token, True).decode()}),
                    spec=dict(targetRef=dict(namespace=NS,name=pod)), status=dict(decision="allow"))
    policy = dict(apiVersion=VERSION, kind="RuntimeSecurityPolicy",
                  metadata=dict(namespace=NS, name="p-"+pod, generation=1, uid=str(uuid.uuid4())), spec=p)
    ctx = dict(ID=str(uuid.uuid4()), Nonce=fresh(), Decision=p["derivation"]["decisionHash"],
               Policy=p["derivation"]["policyHash"], Node=node, UID=uid, Cgroup=str(cgroup),
               Generation=1, KeyName="000b"+fresh(), Recipient=fresh(), GPU=gpu,
               Assignment=alloc, Image=image.split(":")[-1], Model=model)
    save(w/"session.json", ctx)
    nonce = challenge(ctx)
    observation = {"challenge":nonce}
    for family, ref in zip(("vm","gpu"), SIM.values()):
        observation[family] = dict(state="valid", proof_sha256=digest(["synthetic",nonce,family]),
                                   measurement_sha256=ref, issued=now)
    source = digest(observation)
    if case in (6,7):
        observation["gpu" if case == 6 else "vm"] = dict(state="absent")
    save(w/"simulated.json", dict(full=source, presented=observation))
    common = dict(Session=ctx["ID"], Boot=str(uuid.uuid4()), Container=container, Name="vllm",
                  Binding=digest([nonce,observation]), Decision=ctx["Decision"], Policy=ctx["Policy"],
                  KeyName=ctx["KeyName"], Challenge=nonce, PID=os.getpid())
    leaf = dict(Node=node, UID=uid, GPU=gpu, AssignmentSHA256=alloc, ImageDigest=image,
                ModelDigest=model, PodSpecHash=digest(spec), RuntimeClass="nvidia", Cgroup=cgroup, Generation=1)
    body = dict(**common, Evidence=digest(observation), Issued=now, Expires=now+15, Leaf=leaf,
                OwnerVerdict=permit_verdict(observation,ctx))
    local = dict(**common, Node=node, UID=uid, Cgroup=str(cgroup), Generation=1, LeafID=cgroup,
                 Recipient=ctx["Recipient"])
    return dict(Policy=policy, Decision=decision, Pod=subject, DecisionKey=pub,
                ExpectedAgent=agent, VerifierKey=public(verifier), Permit=envelope(verifier,body), Local=local)

def apply(tools, vector, w, label):
    path = w/(label+"-input.json")
    save(path, vector)
    p = subprocess.run([tools/"agent-owner-check","-input",path], capture_output=True, timeout=10)
    if p.returncode not in (0,2):
        raise ValueError("agent input rejected: "+p.stderr[:220].decode())
    result = decode(p.stdout)
    save(w/(label+"-result.json"), result)
    check(result["allowed"] is (p.returncode == 0), "agent output")
    return result

def negatives(tools, v, w, verifier):
    rows = {}
    for test in ("expired","wrong_session","derivation","restart","invalid_signature","acquisition",
                 "generation","old_challenge","wrong_recipient","stale_status","missing_permit"):
        x = copy.deepcopy(v)
        body = x["Permit"]["Body"]
        local = x["Local"]
        if test == "expired":
            body["OwnerVerdict"]["VM"]["Issued"] -= 50
        if test == "wrong_session":
            local["Session"] = "another-session"
        if test == "derivation":
            x["Policy"]["spec"]["ownerRequirements"]["vmPCRSHA256"] = fresh()
        if test == "restart":
            x["Pod"]["status"]["containerStatuses"][0]["containerID"] = "containerd://"+fresh()
        if test == "acquisition":
            body["OwnerVerdict"]["GPU"] = dict(State="acquisition_error")
        if test == "generation":
            x["Policy"]["metadata"]["generation"] += 1
        if test == "old_challenge":
            local["Challenge"] = fresh()
        if test == "wrong_recipient":
            local["Recipient"] = fresh()
        if test == "stale_status":
            x["Policy"]["status"] = dict(attestation=read(w/"agent-result.json")["attestation"])
            body["OwnerVerdict"]["GPU"] = dict(State="absent")
        x["Permit"] = envelope(verifier,body)
        if test == "invalid_signature":
            x["Permit"]["Signature"] = "00"*64
        if test == "missing_permit":
            x["Permit"] = None
        r = apply(tools,x,w,test)
        check(r["allowed"] is False, test)
        if test in ("expired","acquisition","stale_status"):
            check(r["reason"] == dict(expired="VMExpired",acquisition="GPUAcquisitionError",
                                      stale_status="GPUProofMissing")[test],test+" reason")
        rows[test] = r["reason"]
    return rows

def exercise(path, root):
    root.mkdir(mode=0o700,parents=True,exist_ok=False)
    seen = root/"seen"
    seen.mkdir()
    tools = path/"bin"
    actor,reader,verifier = [Ed25519PrivateKey.generate() for _ in range(3)]
    plan = freeze(SIM,{public(actor):"model-owner",public(reader):"reader"})
    pin = digest(plan)
    save(root/"frozen.json",plan)
    tests, rows = {},[]
    with transit(path/"bao") as (api,pub):
        for case in range(1,8):
            w = root/str(case)
            w.mkdir()
            trial = "R214-CPU-dev-"+str(case)+"-"+secrets.token_hex(5)
            signed = request(reader if case == 1 else actor,trial,plan["workload"],int(time.time()))
            grant = authorize(path/"opa",plan,pin,case,trial,signed,w,seen)
            opa = read(w/"opa.json")
            row = dict(case=case, trial=trial, environment="CPU rehearsal", opa=opa,
                       expected=EXPECTED[str(case)], signed_D=False, verified_D_to_P=False, observed=None)
            if grant is None:
                row["observed"] = read(w/"eval.json")["result"][0]["expressions"][0]["value"]["reason"]
            else:
                vector = snapshot(tools,plan,w,case,grant,api,pub,verifier)
                r = apply(tools,vector,w,"agent")
                row.update(signed_D=True,verified_D_to_P=r["trusted"],observed=r["reason"],
                           evidence=r["attestation"],allowed=r["allowed"])
                check(r["trusted"] and r["allowed"] == (case in (2,3)) and r["attestation"],
                      "agent case "+str(case)+" "+r["reason"])
                if case == 3:
                    tests.update(negatives(tools,vector,w,verifier))
            arm = "allow" if row.get("allowed",False) else "deny"
            subprocess.run([tools/"rg-observer","-simulate",arm,"-out",w/"observer"],
                           timeout=12, check=True, stdout=subprocess.DEVNULL)
            r = read(w/"observer/result.json")
            check(r["complete"] is True and r["simulated"] is True and r["generated"] == r["recorded"]
                  and not r["dropped"] and r["leader_exits"] == 1 and r["withdrawn"]
                  and r["exec_count"] == int(arm=="allow"), "independent exec observation")
            row["child_observer"] = {k:r[k] for k in ("simulated","exec_count","leader_exits","dropped",
                                                       "generated","recorded","withdrawn","complete")}
            save(w/"row.json",row)
            rows.append(row)
            print(case,row["observed"],flush=True)
            check(row["observed"] == row["expected"] and (grant is None) == (case==1),"route")
        for test in ("opa_down","bad_identity","signed_request_replay","changed_plan","malformed","undefined"):
            w = root/test
            w.mkdir()
            req = request(actor,trial,plan["workload"],int(time.time()))
            binary = path/"opa"
            if test == "opa_down":
                binary = w/"absent"
            if test == "bad_identity":
                req["body"]["request"]["image"] = "other"
            if test == "signed_request_replay":
                req = signed
            if test in ("malformed","undefined"):
                binary = w/"stub"
                binary.write_text("#!/bin/sh\nprintf '%s' '"+("{" if test=="malformed" else "{}")+"'")
                binary.chmod(0o700)
            try:
                authorize(binary,plan,"0"*64 if test=="changed_plan" else pin,7,trial,req,w,seen)
            except (InvalidSignature, FileExistsError, FileNotFoundError, KeyError, ValueError) as e:
                want = dict(opa_down=FileNotFoundError, bad_identity=InvalidSignature, signed_request_replay=FileExistsError,
                            changed_plan=ValueError, malformed=ValueError, undefined=KeyError)
                check(isinstance(e,want[test]), test+" wrong cause")
                tests[test] = type(e).__name__
            else:
                raise ValueError("accepted "+test)
    save(root/"summary.json",dict(rehearsal=True, profile_sha256=pin, agent_checks=tests, rows=rows))
    print("extra checks",len(tests))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("tools",type=Path)
    p.add_argument("output",type=Path)
    a = p.parse_args()
    os.umask(0o077)
    exercise(a.tools.resolve(),a.output.resolve())
