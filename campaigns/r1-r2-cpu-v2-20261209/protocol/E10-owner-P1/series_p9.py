"""Single-owner R2.14 acquisition driver. Requires the private H0 controller.
No standalone start entry point. The supervisor owns budget, recovery and release.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import traceback
from delivery import keep
from integrated import need
import e10_broker
import lot
import run_d1
from owner import digest, sha, read, save
from p1_adapter import FROZEN, paths
from session_enrollment import RULE, CHECKER, seal, current

def margin(c, required):
    t = c.local(c.d/"lease.json")
    gap = c.horizon.skew(t)
    need(c.valid()>required and t["expires"]-t["start"]==4500 and
         t["usd"]==8.73 and t["deadline"]<=t["expires"]-900 and abs(gap)<4,"stop reserve")
    c.note("clock-check",gap=round(gap,6))

def clocks(c,a,tag):
    try:
        run_d1.timecheck(a,tag)
    except RuntimeError as err:
        if str(err)!="unstable time":
            raise
        need((c.d/(tag+"-clock.json")).is_file(),"clock record")
        margin(c,1200)
        for n in range(1,4):
            a.check_guard()
            run_d1.timecheck(a,tag+"-requalification-%d"%n)
            time.sleep(2)

def isolate(c,a):
    a.check_guard()
    pins=c.local(c.d/"archive-owner-identity")
    need(a.collector.baseline(a.sh)==pins==c.local(c.d/"archive-opened-identity"),"agent continuity")
    need(not any(a.collector.read_tables(a.sh,pins).values()),"dirty tables")
    need(not a.kub("-n rg-h0 get pods -o name").strip(),"unretired pod")
    need(not a.kub("-n rg-h0 get aiplacementdecisions,runtimesecuritypolicies -o name").strip(),"unretired D/P")
    a.progress()

def diagnostics(c,a):
    baseline=c.local(c.d/"archive-opened-identity")
    verified=[]
    for arm in ("grant","withhold"):
        w,=c.d.glob(arm+"-*")
        tip,=[x["status"] for x in c.local(w/"tail")["items"]
              if x.get("status",{}).get("podUID")==c.local(w/"pod-record")["uid"]]
        need(tip["authorizationState"]=="revoked" and
             tip["evidenceSequence"]==len(list(w.glob("archive/*/*.verified"))),"terminal")
        need(c.local(w/"map-pins")==baseline and
             not any(any(c.local(w/("removed-0%d.json"%i)).values()) for i in range(2)),"control cleanup")
        status=c.local(w/"post-T-verdict")
        need(status["valid"] is True and status["authorized_and_compliant"]==(arm=="grant"),"T")
        need(c.local(w/"result.json")["errno"]==(0 if arm=="grant" else 1),"errno")
        need(c.local(w/"revoked-before-exit")["controller_mono_ns"]<=
             c.local(w/"finish-confirmed")["controller_before_ns"],"retirement order")
        verified.append(w.name)
    need(a.collector.baseline(a.sh)==baseline and not any(a.collector.read_tables(a.sh,baseline).values()),"isolation")
    keep(c.d/"probe-qualified",dict(folders=verified,utc=c.utc()))

def record(c,a,w,slot,case):
    positive=case in (2,3)
    policy=read(w/("active" if positive else "owner-refused"))
    att=policy["status"]["attestation"]
    observed=read(w/"execution.json")
    opa=read(w/"owner/opa.json")
    material=read(w/"presentation-manifest")
    uid=read(w/"pod-record")["uid"]
    expected=read(c.s/"cases.json")[str(case)]
    need(opa["allow"] is True and att["reason"]==expected and att["allowed"] is positive
         and att["valid"] is (case<6) and att["podUID"]==uid,"unexpected owner result")
    need(observed["observed_successful_exec"] is positive and observed["dropped"]==0,"exec observation")
    need(set(material["presented"])==({6:{"vm"},7:{"gpu"}}.get(case,{"vm","gpu"})),"presented subset")
    for n in range(2):
        need(not any(read(w/f"removed-0{n}.json").values()),"unclean leaf")
    if positive:
        actual=run_d1.verify_runtime(c,a,slot,w)
        receipt=read(w/"guarded-lot-verified")
        need(actual["lots"]==1 and actual["requests"]==10 and receipt["guarded_deliveries"]==1
             and receipt["decrypted"]==1 and receipt["classifications"]==10,"incomplete delivery")
        workload=dict(key_releases=1,inference_outputs=10,outputs_sha256=receipt["outputs_sha256"],
                      t_sha256=receipt["report_sha256"],cuda_nvml_assignment=True)
    else:
        blocked=read(w/"owner-boundary.json")
        need(blocked["keys_delivered"]==0 and blocked["broker_created"] is False
             and (w/"terminal-ack.json").is_file() and (w/"signed-denial.json").is_file(),"incomplete halt")
        workload=dict(key_releases=0,inference_outputs=0,denial_sha256=blocked["signed_denial_sha256"])
    return dict(case=case,slot=slot["uid_slot"],folder=w.name,uid=uid,opa=opa,attestation=att,
                execution=observed,material=material,workload=workload,cleanup=True)

def unit(c,a,owner,case,commitment,root):
    d=c.d
    name="P1-F-%02d"%case
    slot=lot.plan(name)
    owner.guard("vllm")
    margin(c,1650)
    need(c.local(d/"switch-deadline")-time.time()>950 and not (d/"finish").exists(),"restoration margin")
    isolate(c,a)
    current(c,root,commitment,time.time_ns())
    old=set(d.glob("vllm-*"))
    reserve=dict(case=case,session=c.session,slot=name,id=name+"-"+secrets.token_hex(8),
                 freeze=commitment,parent_freeze=FROZEN,issued_ns=time.time_ns())
    if case==2:
        old_ticket=read(c.STATE/"e10-p8"/(name+".reserved"))
        need(old_ticket["id"]!=reserve["id"] and old_ticket["freeze"]==reserve["parent_freeze"] and old_ticket["freeze"]!=reserve["freeze"],
             "new linked reservation required")
        reserve.update(previous_id=old_ticket["id"],previous_session="P8",
                       previous_reason="GPUIdentityMismatchBeforeChallenge")
    need(all(read(path)["freeze"]==commitment for path in d.glob("P1-F-*.reserved")),
         "earlier enrollment changed")
    save(d/(name+".reserved"),reserve)
    keep(d/name,dict(slot,reservation=c.session,utc_ns=time.time_ns(),boot=c.local(d/"archive-owner-identity")["boot"]))
    c.note("reserved-model",slot=name)
    with (d/(name+".log")).open("xb") as log,(d/(name+".err")).open("xb") as error:
        status=subprocess.call([sys.executable,"-B",c.s/"admit6.py","vllm"],
            env=dict(os.environ,RG_E10_CYCLE=name),stdout=log,stderr=error,stdin=subprocess.DEVNULL,timeout=710)
    keep(d/(name+".rc"),status)
    need(status==0,"model hold "+name)
    w,=set(d.glob("vllm-*"))-old
    clocks(c,a,"after-"+name)
    isolate(c,a)
    evidence=record(c,a,w,slot,case)
    for earlier in d.glob("P1-F-*.evidence.json"):
        other=read(earlier)
        need(other["uid"]!=evidence["uid"] and other["opa"]["decision_id"]!=evidence["opa"]["decision_id"]
             and other["attestation"]["challengeSHA256"]!=evidence["attestation"]["challengeSHA256"],
             "attempt context reused")
    evidence["files"]={str(p.relative_to(w)):sha(p.read_bytes()) for p in sorted(w.rglob("*"))
                       if p.is_file() and not p.is_symlink()}
    fn=d/(name+".evidence.json")
    save(fn,evidence)
    save(d/(name+".verified"),dict(slot=name,verified=True,folder=w.name,id=reserve["id"],
                                   evidence_sha256=sha(fn.read_bytes()),at_ns=time.time_ns()))
    c.note("model-complete",slot=name,reason=evidence["attestation"]["reason"])

def execute(c,owner):
    d=c.d
    a=owner.admission
    owner.preflight()
    formal=c.STATE/"e10-p8"
    need(c.previous==formal and c.prior.name=="e10-n10" and
         c.local(formal/"view.json")["status"]=="PowerState/deallocated",
         "prior lease or configuration baseline")
    prior=c.local(formal/"P1-F-02.reserved")
    need(c.local(formal/"driver.rc")==c.local(formal/"P1-F-02.rc")==1
         and prior["previous_id"]=="P1-F-02-46b2096c7cfeebed"
         and prior["case"]==2 and prior["id"]=="P1-F-02-a7505ae125633630"
         and prior["freeze"]==FROZEN and not list(formal.glob("P1-F-*.verified"))
         and len(list(formal.glob("P1-F-*.reserved")))==1,"P8 disposition")
    need(c.local(formal/"lease.json")["scope"]=="E10-P8" and
         c.local(formal/"step-restore.rc")==c.local(formal/"step-closed.rc")==0 and
         c.local(formal/"boot-pin.ready.json")["verified"]["source"]=="n10","previous identity")
    from package_p5 import check_controller
    check_controller(c.s,c.local(formal/"guest-identity"),c.s/"workload.json")
    need(time.time()+4500<=1797683400,"last start")
    need(d.name=="e10-p9" and c.ALLOWED=={c.GPU} and sha(c.GPU.encode())=="e3b466bea59d8241bf31c8474e30d0f3f7b75e7966b4fe0b4c34dac8d1c4abc3","asset")
    need(not any((d/f).exists() for f in ("lease.json","start","off","single-entry","stop","owner-enrollment")),"one reservation")
    root,opa,tools,info=paths()
    need(sha((c.s/"check-enrollment").read_bytes())==CHECKER and
         os.access(c.s/"check-enrollment",os.X_OK) and
         digest(read(root/"anchors.json"))==info["trust_sha256"],"enrollment inputs")
    need(digest(read(root/"plan.json"))==info["owner_sha256"] and
         read(root/"case01/receipt.json")["facts"]["observed"]["allow"] is False,"reader control")
    need(all((d/f).is_file() for f in ("device","bao")) and (c.prior/"off").is_file(),"private prerequisites")
    need((Path(os.environ["RG_P1_VERIFIER_CONFIG"])).is_file(),"missing verifier client configuration")
    original=c.base/"E10-live-20261218-D1/plan/frozen.json"
    need(c.sha(original.read_bytes())=="7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c","D1 baseline")
    keep(d/"design.json",c.local(original))
    keep(d/"single-entry",dict(start_utc=time.time(),pid=os.getpid(),scope="E10-P9",
         rule_sha256=digest(RULE),owner_freeze=FROZEN,pins=e10_broker.preflight()))
    try:
        owner.start_and_confirm()
        from r214_preflight import prepare
        commitments=[]
        def enroll(controller,admission):
            diagnostics(controller,admission)
            owner.guard("switch")
            need(not commitments, "duplicate enrollment")
            commitments.append(seal(controller,root))
            controller.note("owner-enrolled",freeze=commitments[0])
        prepare(c, a, owner, margin=margin, clocks=clocks, diagnostics=enroll,
                check_controller=check_controller)
        keep(d/"signer-public-check",e10_broker.install(a))
        clocks(c,a,"protected")
        commitment,=commitments
        for case in range(2,8):
            unit(c,a,owner,case,commitment,root)
        need(len(list(d.glob("P1-F-*.verified")))==6,"coverage")
        keep(d/"p1-finished",dict(at=c.utc()))
    except BaseException:
        keep(d/"incident",traceback.format_exc().encode())
        raise
    finally:
        try:
            if (d/"inspect").exists() and (d/"create-folder.out").exists() and not (d/"stop").exists():
                owner.step("restore")
                if (d/"archive-opened-identity").exists():
                    owner.step("closed")
        finally:
            owner.stop_and_verify()
    keep(d/"owner-closed",dict(utc=time.time()))
