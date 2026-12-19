"""Verify a closed P1 acquisition with independent pins and private originals.
Never derives a trust anchor from a presented subset. No live service requests.
"""
from pathlib import Path
import subprocess
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from owner import CONTEXT, check, decode, digest, read, sha, wire
from attestation import load_source, present, challenge
from attestation_live import _assessment
from attempt_replay import verify as verify_boundary
from attempt_maps import verify as verify_maps
import lot

def guarded_lot(w, binary, delivery, verifier_public, slot):
    service, tx = w/"e10-broker", w/"transaction"
    tip = read(tx/"begin-01")
    enrollment = read(service/"enrollment.json")
    report, = (w/"archive").glob(f"*/{tip['tip']:020}.published.json")
    receipt = read(report.with_name(f"{tip['tip']:020}.verified"))
    check(sha(report.read_bytes())==receipt["raw"]==tip["sha"], "signed report changed")
    result=subprocess.run([lot._verifier(binary),"-evidence-file",report,"-policy-file",w/"active",
        "-p256-public-hex",enrollment["point"],"-trust-binding-sha256",enrollment["enrollment"]["binding"],
        "-max-age","15s","-max-authorization-age","15s","-now-unix",str(receipt["received"])],
        timeout=10,capture_output=True,check=True)
    parsed=decode(result.stdout)
    check(parsed["valid"] is parsed["authorized_and_compliant"] is True and parsed["checks"]
          and all(item["passed"] is True for item in parsed["checks"]), "report replay")
    ctx=read(tx/"receipt-review")["context_sha256"]
    verified=lot.finalize(w,slot,bytes.fromhex(verifier_public),ctx,delivery)
    check(verified==read(w/"guarded-lot-verified") and verified["report_sha256"]==tip["sha"]
          and read(w/"corroborated")["cuda_nvml_assignment"] is True, "application proof")
    return verified

def replay(folder, case, *, pins, plan, frozen, gate, keys, binary, opa, delivery):
    slot=f"P1-F-{case:02d}"
    d=Path(folder)
    ticket=read(d/(slot+".reserved"))
    closed=read(d/(slot+".verified"))
    evidence=d/(slot+".evidence.json")
    check(closed["evidence_sha256"]==sha(evidence.read_bytes()) and closed["slot"]==ticket["slot"]==slot
          and ticket["freeze"]==digest(frozen) and ticket["case"]==case and
          frozen["trust_sha256"]==digest(pins) and digest(plan)==frozen["owner_sha256"],"frozen inputs")
    obs=read(evidence)
    w=d/obs["folder"]
    check(w.resolve().parent==d.resolve() and w.name.startswith("vllm-") and w.name==closed["folder"],"unit")
    for item,h in obs["files"].items():
        file=w/item
        check(file.resolve().is_relative_to(w.resolve()) and not file.is_symlink() and
              sha(file.read_bytes())==h,"archive digest")
    auth=w/"owner"
    signed=read(auth/"request.json")
    check(signed["key"]==frozen["keys"]["model-owner"] and signed["body"]["trial"]==ticket["id"],"principal")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(signed["key"])).verify(
        bytes.fromhex(signed["signature"]),CONTEXT+wire(signed["body"]))
    inp=read(auth/"input.json")
    owner=read(auth/"data.json")["owner"]
    check(owner["constraints"]==plan["cases"][str(case)] and owner["workload"]==inp["request"]==plan["workload"]
          and inp==dict(**signed["body"],authenticated=True,subject="model-owner",revision=owner["revision"]),
          "OPA context")
    check(sha(opa.read_bytes())==frozen["pins"]["opa"] and
          sha(Path(__file__).with_name("launch.rego").read_bytes())==plan["rego"],"Rego executable")
    raw=subprocess.check_output([opa,"eval","--format=json","--strict-builtin-errors","--fail","-i",
        auth/"input.json","-d",Path(__file__).with_name("launch.rego"),"-d",auth/"data.json",
        "data.runtimeguard.launch.decision"],timeout=10)
    response=decode(raw)["result"][0]["expressions"][0]["value"]
    check(response==read(auth/"eval.json")["result"][0]["expressions"][0]["value"] and response["allow"] is True
          and digest(response)==obs["opa"]["response_sha256"] and digest(inp)==obs["opa"]["input_sha256"],"OPA")
    ctx=read(w/"verifier")["Session"]
    origin=read(w/"challenge-v1")
    check(ctx==origin["session"] and challenge(ctx)==origin["challenge"] and
          inp["placement"]["assignment_sha256"]==ctx["Assignment"] and inp["placement"]["uid"]==ctx["UID"]
          and inp["placement"]["node"]==ctx["Node"],"fresh binding")
    chosen,manifest=present(load_source(w),omit={6:"gpu",7:"vm"}.get(case))
    actual={f.name:f.read_bytes() for f in (w/"presentation").iterdir()}
    check(actual==chosen and manifest==read(w/"presentation-manifest"),"presentation drift")
    stamp=read(w/"expected")["Issued"]
    assessment=_assessment(actual,pins,ctx,stamp,origin["started"],stamp,50)
    check(assessment==read(w/"component-assessment"),"attestation revalidation")
    projection=verify_boundary(w,case,gate,**keys)
    maps=verify_maps(w,projection)
    check(projection["opa_decision_id"]==response["decision_id"] and
          projection["reason"]==obs["attestation"]["reason"],"agent receipt")
    if case in (2,3):
        receipt=guarded_lot(w,binary,delivery,keys["verifier_key"],slot)
        projection["keys_delivered"]=receipt["guarded_deliveries"]
    return dict(case=case,attempt=ticket["id"],evidence_sha256=closed["evidence_sha256"],
        uid_sha256=sha(ctx["UID"].encode()),challenge_sha256=origin["challenge"],opa=obs["opa"],
        workload=obs["workload"],control=projection,table_check=maps,
        presented=sorted(actual),physical_link="device evidence and privileged host attribution")
