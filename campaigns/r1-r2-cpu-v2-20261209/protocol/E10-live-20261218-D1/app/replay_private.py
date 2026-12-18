"""Replay the private A11 device controls and the first running bound vLLM sample.

Only the original D, P, T, observations and fixed-token H0 checks are historical.
The outer E10 transport envelope, session instruction and Ed25519 verifier are
local, ephemeral test fixtures. No historical key or CUDA model is used here.
No evidence, Pod or output file is created by the replay.
"""
import ast
import copy
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import zlib
import base64

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

HERE=Path(__file__).resolve().parent
PROTO=HERE.parents[1]
sys.path[:0]=[str(HERE),str(PROTO/"H100-launch-20261218-A11")]
import assemble11
import e10_preflight as e
import e10_workload as w
import overlay

def maps_only(out):
    """Reuse the actual pure A11 map decoder without importing an Azure controller."""
    guard=SimpleNamespace(wire=e.canon)
    ns=dict(sha=e.sha,require=e.need,socket=socket,struct=struct,tls5=guard,
            decode=lambda seq:bytes(int(b,0) if isinstance(b,str) else b for b in seq))
    for src,names in [("h0profile.py",{"fnv"}),("admit6.py",{"word","match_maps","verify_pending"})]:
        forms=ast.parse((out/src).read_text()).body
        functions=[f for f in forms if isinstance(f,ast.FunctionDef) and f.name in names]
        e.need(len(functions)==len(names),"map inspector unavailable")
        exec(compile(ast.Module(functions,type_ignores=[]),src,"exec"),ns)
        if "fnv" in names:
            ns["policy"]=SimpleNamespace(fnv=ns["fnv"])
    return ns

def verify_sample(d, out, pre):
    load=lambda f:e.read(work/f)
    read=lambda f:e.read(d/f)
    work,=d.glob("vllm-*")
    ctrl,body=e.bundle(d,d)
    sample=[e.read(f) for f in sorted(work.glob("sample-*"))[:10]]
    x=next(v for v in sample if v["ob"]["Phase"]=="running" and v["hub"] and v.get("chain"))
    o,pin,external=load("observation"),load("pin"),load("external")
    permit,hook=load("permit")["Body"],load("hook")["observed"]
    guide=read("guest-identity")
    status=x["chain"]["tip"]["status"]
    maps=maps_only(out)
    issued=int(x["utc"])
    leaf=int(o["Cgroup"])
    seq=status["evidenceSequence"]
    archive=work/"archive"/o["UID"]
    report=archive/f"{seq:020}.published.json"
    e.need(e.read(report)["status"]==status and e.read(archive/f"{seq:020}.verified")["raw"]==e.sha(report.read_bytes()),
           "live report mismatch")
    proc=subprocess.run([e.VERIFIER,"-evidence-file",report,"-policy-file",work/"active",
        "-p256-public-hex",e.point(work),"-trust-binding-sha256",external["Binding"],
        "-max-age","15s","-now-unix",str(issued)],capture_output=True,timeout=5)
    verdict=json.loads(proc.stdout)
    e.need(proc.returncode==0 and [k["passed"] for k in verdict["checks"] if k["name"]=="signature"]==[True],
           "live T failed")
    pins=read("archive-opened-identity")
    live,=x["policies"]
    maps_id=maps["match_maps"](x["maps"],leaf,live["spec"])
    policy_valid=pre.audit.verify((work/"token").read_bytes(),live["spec"],bytes.fromhex((d/"decision.pub").read_text()),pin,issued)
    e.need(permit["Session"]==external["Session"] and permit["Leaf"]==pin["leaf"] and
           x["ob"]["UID"]==o["UID"]==status["podUID"] and x["ob"]["Cgroup"]==o["Cgroup"]==status["cgroupID"] and
           x["ob"]["ContainerID"]==o["ContainerID"]==hook["container_id"] and
           x["ob"]["PID"]==o["PID"]==hook["pid"] and x["ob"]["Boot"]==o["Boot"]==hook["boot"] and
           x["ob"]["GPU"]==o["GPU"] and x["ob"]["ContainerDeviceObserved"] is True and
           x["ob"]["RestartCount"]==0 and x["mount"]==o["OCIConfigSHA256"],"model identity")
    # Local-only substitute for the proposed D1 context, NOT a historical key recipient.
    plan=dict(recipient=w.spki(rsa.generate_private_key(public_exponent=65537,key_size=3072)),
              first=1,count=10,arm="guard",deadline=issued+420)
    ctx=dict(profile=overlay.PROFILE,stack_pin=pre.manifest(),session=permit["Session"],node=o["Node"],
        boot=o["Boot"],gpu=o["GPU"],uid=o["UID"],container_id=o["ContainerID"],agent_id=pins["container"],
        nonce=e.sha(b"TEST-ONLY-D1-PREFLIGHT"),decision_hash=status["decisionHash"],policy_hash=status["policyHash"],
        binding_hash=external["Binding"],assignment_hash=pin["leaf"]["AssignmentSHA256"],attestation_hash=external["Evidence"],
        image=o["Image"],vllm="0.34.0",runtime_class=o["RuntimeClass"],leaf=leaf,generation=pin["leaf"]["Generation"],
        deadline=permit["Expires"],pid=o["PID"],process_start_ns=hook["process_start_ticks"]*10**9//guide["hz"],
        admission=pin,decision_key=(d/"decision.pub").read_text(),e10=plan,**ctrl)
    native={"lsm_exec","lsm_file_open","lsm_connect"}<=set(x["hooks"])
    agent,=x["agent"]
    sts,=agent["status"]["containerStatuses"]
    guard=read("guard-active.json")["properties"]
    body.update(schema="rg-h100-enforce-v5",action="E10",context=ctx,issued=issued,deadline=ctx["deadline"],
        engine="vllm",revision=pre.MODEL,manifest_sha256=pre.manifest(),active_lsms=x["lsms"],
        attached=sorted(pre.HOOKS) if native else [],valid=verdict["valid"],
        authorized_and_compliant=verdict["authorized_and_compliant"],hardware_binding=external["Binding"]==status["trustBinding"],
        cc_on=guide["cc"],trusted_derive=policy_valid["decisionHash"]==status["decisionHash"] and
        policy_valid["policyHash"]==status["policyHash"],shutdown_protection=guard["status"]=="Enabled" and
        guard["taskType"]=="ComputeVmShutdownTask" and read("lease.json")["deadline"]-issued>210,
        no_trace_loss=not (status.get("lossUnknown") or status.get("eventsDroppedSinceLastEvidence")),
        hook_mandatory=read("host-verified")["config"]==guide["runtime"],agent_live=sts["ready"] and
        sts["restartCount"]==0 and sts["containerID"]==pins["container"] and agent["metadata"]["uid"]==pins["pod"],
        provisional_deny=any(maps["verify_pending"](q["maps"],leaf) for q in sample if "maps" in q and q["utc"]<issued),
        independent_assignment=external["Assignment"]==ctx["assignment_hash"],secure_boot=guide["secure_boot"],
        fresh_attestation=permit["Issued"]<=issued<permit["Expires"],key_certified=permit["KeyName"]==external["KeyName"],
        private_network=guide["network"],cgroup_v2=guide["v2"],btf=x["btf"],map_readback=bool(maps_id),
        map_enforcement=1,deny_override=0,benchmark_mode=0,policy=live,token=(work/"token").read_text(),
        paths=live["spec"]["deviceAccess"]["allowedDevicePaths"],immutable_model=guide["model_checked"],
        native_hooks=native,observed_oci_peer=x["hub"])
    key=ed25519.Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
    sign=lambda b:dict(body=b, signature=key.sign(pre.canonical(b)).hex())
    receipt=sign(body)
    verdict=pre.validate(receipt,pub,ctx,x["utc"],"E10")
    e.need(verdict["preflight_consistent"] and verdict["key_release"] is False,"unexpected preflight")
    q=dict(action="E10",stage="acquire",challenge="a"*64,context_sha256="b"*64,session=ctx["session"])
    outer=sign(dict(request=q,issued=issued,expires=min(issued+5,ctx["deadline"]),
                    reserved_by_external_ledger=True,receipt=receipt))
    e.frame_check(outer)
    never_opened=0
    controls=pre.d1_open_controls(body["device_test"])
    for variant in ["token","mode","wrong_event","wrong_pid","counter","generation","loss","residue","expiry","tamper","h0"]:
        altered=copy.deepcopy(body)
        copy_controls=copy.deepcopy(controls)
        item=copy_controls["withhold"]
        if variant=="token":
            altered["token"]=altered["token"][:-4]+"0000"
        elif variant=="mode":
            altered["map_enforcement"]=0
        elif variant=="wrong_event":
            item["event"][-1]=0
        elif variant=="wrong_pid":
            item["event"][2]+=1
        elif variant=="counter":
            item["reports"][1]["status"]["behavior"]["deviceAccessDenied"]+=1
        elif variant=="generation":
            item["reports"][1]["status"]["policyGeneration"]+=1
        elif variant=="loss":
            item["reports"][1]["status"]["lossUnknown"]=True
        elif variant=="residue":
            item["clean"][-1]["file_rules"]=[{}]
        elif variant=="h0":
            altered["h0_vllm"]["labels"][0]="invalid"
        if copy_controls!=controls:
            raw=e.canon(copy_controls)
            altered["device_test"]=base64.b64encode(zlib.compress(raw)).decode()
            altered["context"]["device_binding"]["control_sha256"]=e.sha(raw)
        bad=sign(altered)
        if variant=="tamper":
            bad["body"]["issued"]-=1
        try:
            pre.validate(bad,pub,altered["context"],ctx["deadline"] if variant=="expiry" else x["utc"],"E10")
        except (ValueError,InvalidSignature):
            never_opened+=1
        else:
            raise ValueError("missed rejection: "+variant)
    return dict(scope="offline A11 replay / synthetic D1 envelope",live_grants=0,gpu_runs=0,
        raw_current_evidence_used=False,historical_reports=sum(p["reports_checked"] for p in controls.values())+1,
        historical_model_report_sequence=seq,device_arms=len(controls),frame_bytes=len(e.canon(outer))+1,
        control_attachment_bytes=len(e.canon([ctrl,{k:body[k] for k in ("device_test","h0_reference","h0_vllm")}])),
        stack_pin=pre.manifest(),accepted_preflight=1,rejected_negative_cases=never_opened,
        original_hardware_binding_verified=read("comparison.json")["hardware_binding_verified"],
        original_model_assignment_hardware_verified=external["hardware_verified"])

def main(ledger):
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        out=Path(tmp)/"assemble"
        assemble11.build(out)
        overlay.apply(out)
        sys.path.insert(0,str(out/"verified"/"H100-R5-20261217"))
        import preflight
        print(json.dumps(verify_sample(ledger,out,preflight),sort_keys=True))

if __name__=="__main__":
    main(Path(sys.argv[1]))
