"""Admission of a held application. No cloud credentials or infrastructure operations."""
from pathlib import Path
import json
import os
import secrets
import shlex
import time
import attempt
import attestation_live
from session_enrollment import current, check_mapping
import campaign
from owner import (authorize, check, digest, sha, wire, issue, read, request,
                   save, CONTEXT)

FROZEN = "93b13fd853519e0cb964bd15d53bdca6fd547b205a2f10baeef312e3ec4fe432"
rollback = None

def paths():
    private = Path(os.environ["RG_P1_PRIVATE"])
    root = private / "formal-p1"
    opa = private / "opa"
    info = read(root / "freeze.json")
    check(digest(info) == FROZEN and campaign.pin(opa) == info["pins"], "owner policy drift")
    return root, opa, private / "bin", info

def held(a, w, o, ob):
    return attempt.held(a,w,o,ob)

def decide_opa(folder, case, trial, mapping, allocation, plan, frozen):
    root, opa, tools, info = paths()
    check(frozen["parent"] == FROZEN and digest(plan) == frozen["owner_sha256"],
          "session owner policy drift")
    check(case in range(2,8) and mapping["Name"]=="vllm" and
          mapping["Image"]==plan["workload"]["image"].split("@sha256:")[1]
          and mapping["RuntimeClass"]=="nvidia" and mapping["Model"]==plan["workload"]["model_digest"]
          and allocation==sha(wire(mapping,True)),"request differs from held workload")
    actor = campaign.principal(root,info,"model-owner")
    signed = request(actor,trial,plan["workload"],int(time.time()))
    # These are observed controller inputs, never selected by the workload.
    signed["body"]["placement"] = dict(uid=mapping["UID"], node=mapping["Node"],
        assignment_sha256=allocation,container=mapping["Container"],pod_spec_sha256=mapping["PodSpecHash"])
    signed["signature"] = actor.sign(CONTEXT+wire(signed["body"])).hex()
    grant=authorize(opa,plan,frozen["owner_sha256"],case,trial,signed,folder,root/"used")
    check(grant is not None, "OPA denied the application")
    return tools, plan, grant

def read_policy(a,w,pod_uid,decision,derived):
    """Pin one API object and generation after independent derivation.

    D status can become visible after a provisional P has been created.
    A transient nonmatching spec cannot authorize a launch. Once a matching
    generation is seen, loss or replacement of that identity is terminal.
    """
    identity=None
    selected=None
    for index in range(13):
        raw=a.sh("k3s kubectl -n rg-h0 get runtimesecuritypolicies -o json")
        candidates=[q for q in json.loads(raw)["items"]
                    if q.get("spec",{}).get("binding",{}).get("podUID")==pod_uid]
        a.saveb(w/f"policy-read-{index:02d}",dict(matches=candidates))
        check(len(candidates)<=1,"ambiguous owner policy")
        if candidates:
            p=candidates[0]
            meta=p["metadata"]
            gen=meta["generation"]
            owners=[x for x in meta["ownerReferences"] if x.get("controller") is True]
            check(p["kind"]=="RuntimeSecurityPolicy" and not meta.get("deletionTimestamp") and
                  meta["namespace"]==decision["namespace"] and meta["name"] and meta["uid"]
                  and type(gen) is int and gen>=1 and len(owners)==1 and
                  owners[0]["kind"]=="AIPlacementDecision" and owners[0]["name"]==decision["name"]
                  and owners[0]["uid"], "owner policy identity")
            current=(meta["uid"],meta["name"],owners[0]["uid"])
            if identity is None:
                identity=current
            check(identity==current,"owner changed during reconciliation")
            matches=wire(p["spec"])==wire(derived)
            if selected is not None:
                check(gen==selected and matches,"policy changed during pin")
                return p
            if matches:
                selected=gen
                continue
        else:
            check(identity is None,"policy disappeared during pin")
        if index<12:
            time.sleep(.25)
    raise ValueError("no stable independently derived owner policy")


def decision(a,w,arm,m,alloc,record):
    slot = os.environ["RG_E10_CYCLE"]
    case = a.p1_case()
    res = read(a.d/(slot+".reserved"))
    check(res["slot"] == slot == f"P1-F-{case:02d}" and res["case"] == case and
          arm=="vllm" and record["uid"]==m["UID"] and record["node"]==m["Node"]
          and res["parent_freeze"]==FROZEN and res["session"]==a.session,"attempt mismatch")
    root,_,_,_=paths()
    enrolled,plan,frozen=current(a,root,res["freeze"],res["issued_ns"])
    check_mapping(enrolled,m,a.session)
    w1=w/"owner"
    w1.mkdir(mode=0o700)
    target=dict(name=record["pod"],namespace="rg-h0")
    dec=dict(name="d-"+record["pod"],namespace="rg-h0")
    leaf=dict(UID=m["UID"],Node=m["Node"],GPU=m["GPU"],AssignmentSHA256=alloc,
              ImageDigest=a.audit.IMAGE,ModelDigest=m["Model"],RuntimeClass="nvidia",
              PodSpecHash=m["PodSpecHash"],Cgroup=int(m["Cgroup"]))
    agent=read(a.d/"controllers-owner.json")["agent"]["image"]
    check(agent==read(a.s/"images.json")["agent"]["image"],"loaded agent image")
    pin=dict(target=target,decision=dec,leaf=leaf,agent=agent)
    guide=read(a.d/"guest-identity")
    devices=guide["devices"]
    rules=a.policy.signed(guide["python"],devices,guide["tools"])
    a.g.rule_check(rules)
    rules["gpu_access_request"]=dict(assignment_sha256=alloc,allowed_device_paths=devices)
    tools,plan,grant=decide_opa(w1,case,res["id"],m,alloc,plan,frozen)
    now=int(time.time())
    payload=dict(decision_id=dec["name"],decision_version=1,decision_epoch=now,
        decision_nonce=secrets.token_hex(32),pod_uid=m["UID"],pod_spec_hash=m["PodSpecHash"],
        image_digest=a.audit.IMAGE,model_digest=m["Model"],node_identity=m["Node"],
        gpu_identity=m["GPU"],runtime_class="nvidia",evidence_hash=alloc,
        issued_at=now-1,expires_at=now+480,**rules)
    key=(a.d/"decision.pub").read_text().strip()
    connection=read(a.d/"bao-connection")
    client=a.lab_bao.Transit(connection["socket"])
    client.token=connection["token"]
    token,derived=issue(w1,tools,client.api,key,payload,plan,agent,"rg-h0",record["pod"],grant)
    tok=wire(token,True)
    check(a.audit.wire(token)==tok,"token encoding")
    a.saveb(w/"token",tok)
    a.saveb(w/"payload",read(w1/"payload.json"))
    a.saveb(w/"bao.signature",read(w1/"bao.signature"))
    obj=dict(apiVersion="aiops.imperium.io/v1alpha1",kind="AIPlacementDecision",
      metadata=dict(**dec,annotations={"ai.sovereign.io/placement-token":tok.decode()}),
      spec=dict(targetRef=target,policyRef=dict(name="h0-device",namespace="rg-h0"),
                placementToken=dict(required=True,ttlSeconds=480)))
    a.saveb(w/"decision",obj)
    a.check_guard()
    a.sh("k3s kubectl create -f -",a.wire(obj))
    patch=dict(status=dict(decision="allow",observedGeneration=1,nodeName=m["Node"]))
    a.sh("k3s kubectl -n rg-h0 patch aiplacementdecision "+shlex.quote(dec["name"])+
          " --subresource=status --type=merge -p "+shlex.quote(json.dumps(patch)))
    p=read_policy(a,w,m["UID"],dec,derived)
    a.saveb(w/"policy",p)
    leaf["Generation"]=p["metadata"]["generation"]
    a.saveb(w/"pin",pin)
    check(wire(derived)==wire(p["spec"]),"P spec mismatch")
    trace=a.au.gate.audit.verify(tok,p["spec"],bytes.fromhex(key),pin,int(time.time()))
    a.note("D-P-owner",generation=leaf["Generation"],arm=arm)
    return pin,trace

def before_enroll(a,w,cycle):
    global rollback
    root,_,_,info=paths()
    slot = os.environ["RG_E10_CYCLE"]
    res = read(a.d/(slot+".reserved"))
    pins,plan,frozen=current(a,root,res["freeze"],res["issued_ns"])
    check(rollback is None and res["case"] == a.p1_case() and res["session"] == a.session
          and read(w/"owner/data.json")["owner"]["constraints"] == plan["cases"][str(a.p1_case())]
          and read(w/"owner/request.json")["body"]["trial"] == res["id"],"wrong pinned enrollment")
    check_mapping(pins,read(w/"mapping"),a.session)
    omit={6:"gpu",7:"vm"}.get(a.p1_case())
    rollback=attestation_live.install(a.delivery.live_gate,pins=pins,omit=omit,max_age=50)

def after_attestation(a,w,record,pins,trust,statement,cycle):
    if a.p1_case() in (2,3):
        return False
    return attempt.after_attestation(a,w,record,pins,trust,statement,cycle)

def finished(a,w):
    global rollback
    try:
        return attempt.finish(a,w)
    finally:
        if rollback is not None:
            action,rollback=rollback,None
            action()
