"""Non-granting Q7 or Q8 contrasts on closed, independently archived Pod copies.

One authenticated initial platform context and the first signed broker
challenge per positive Pod. No key material, identifiers, ciphertexts,
model responses or free-form diagnostic strings are exported.
"""
import argparse
import collections
import copy
import json
from pathlib import Path
import re
import sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import verify as v
from platform_check import validate as validate_platform, verify_gpu, decode, cryptographic_identity
from native import assess, check_companion, validate_identity

COHORTS = ("Q7","Q8")
CASES = (
    "uncertified", "unapproved_boot", "stale_gpu", "cross_session", "wrong_d",
    "wrong_p", "wrong_generation", "wrong_uid", "wrong_node", "wrong_cgroup",
    "unassigned_gpu", "wrong_recipient", "wrong_challenge", "bad_signature",
    "stale_sequence", "wrong_lot", "incomplete", "expired",
)
FIELDS = {
    "wrong_d": ("Decision","decisionHash"), "wrong_p": ("Policy","policyHash"),
    "wrong_generation": ("Generation","policyGeneration"), "wrong_uid": ("UID","podUID"),
    "wrong_node": ("Node","nodeName"), "wrong_cgroup": ("Cgroup","cgroupID"),
}
METHODS = {
    "uncertified":"missing_AK_certification",
    "unapproved_boot":"different_expected_PCR_composite",
    "stale_gpu":"NRAS_replay_at_receipt_plus_61s",
    "cross_session":"changed_session_identifier_in_companion_preimage",
    **{k:"changed_expected_binding_and_original_T" for k in FIELDS},
    "unassigned_gpu":"different_GPU_in_independent_mapping",
    "wrong_recipient":"original_possession_signature_other_enrolled_public_key",
    "wrong_challenge":"other_pending_nonce_and_signed_challenge",
    "bad_signature":"one_bit_change_in_T_signature_r",
    "stale_sequence":"original_signed_request_after_advancing_pending_sequence",
    "wrong_lot":"original_signed_request_against_pending_lot_two",
    "incomplete":"unsigned_incomplete_status_mutation_only",
    "expired":"historical_evaluation_at_heartbeat_plus_16s",
}


def expect_rejection(fn, exc=InvalidSignature, message=None):
    """Only count the specified failure. A parse error is never a successful denial."""
    try:
        fn()
    except exc as err:
        if message is not None and str(err)!=message:
            raise ValueError("unrelated failure")
        return True
    return False


def different(value):
    v.check(value,"empty contrast field")
    return ("1" if value[0]!="1" else "0")+value[1:]


class First:
    """Hold only initial assignment and first guarded challenge in memory."""
    def __init__(self, path, pins=None, cohort="Q7"):
        v.check(cohort in COHORTS,"unknown cohort")
        src = v.Folder(path)
        spec = src.obj("transaction/spec")
        match = re.fullmatch(r"D1-"+cohort+r"-valid-(0[1-9]|10)",spec["uid_slot"])
        v.check(match and spec["parent"]=="D1-F-valid-"+match[1] and
                (cohort!="Q8" or spec.get("previous_epoch")=="D1-Q7-valid-"+match[1]) and
                spec["phase"]=="functional" and spec["engine"]=="vllm" and
                v.wire(spec["rows"])==v.wire([dict(arm="guard",lot=i) for i in range(1,11)]),
                "inconsistent positive design or cohort lineage")
        self.cohort = cohort
        self.number = int(match[1])
        cmdpin = enpin = None
        if pins is not None:
            pin = pins[spec["uid_slot"]]
            cmdpin,enpin = pin["command_sha256"],pin["enrollment_sha256"]
            v.check(all(re.fullmatch("[a-f0-9]{64}",s) for s in [cmdpin,enpin]),"pin format")
        full = v.replay(path,cmdpin,enpin,platform=True)
        v.check(full["platform_signatures_checked"] and full["historical_only"] and
                full["companion_signatures"]==full["proofs_of_possession"]==10 and
                full["outputs"]==100 and not full["refused"] and full["control_rows"]==0 and
                all(x["observed_delivery"] and x["valid"] and x["authorized_and_compliant"]
                    and x["reason"]=="grant" for x in full["observations"]), "positive control missing")
        self.expected = src.obj("expected")
        self.authority = src.obj("external")
        self.bundle = src.obj("bundle")
        self.verifier = self.expected["Verifier"]
        self.fixture = src.obj("nras/fixture.json")
        self.received = self.fixture["ReceivedMS"]/1000
        record = src.obj("e10-broker/enrollment.json")
        self.en = record["enrollment"]
        self.ctx = self.en["session"]
        self.recipient = record["recipient"]
        self.recipient_key = serialization.load_der_public_key(v.un64(self.recipient))
        self.point_hex = record["point"]
        self.point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(self.point_hex))
        self.q = src.obj("e10-broker/000.request")
        self.proof = src.obj("e10-broker/000.possession")["signature"]
        host = src.obj("e10-broker/host-000.json")
        self.seq = host["input"]["ReportSequence"]
        self.sig = host["answer"]["signature"]
        self.report = src.bytes(f'archive/{self.ctx["UID"]}/{self.seq:020d}.published.json')
        self.obj = v.strict(self.report)
        self.s = self.obj["status"]
        self.previous = self.s.get("previousEvidenceDigest","")
        self.status = src.obj("e10-broker/000.reply")["reply"]["verdict"]
        first = full["observations"][0]
        v.check(self.q["arm"]=="guard" and self.q["lot"]==self.q["sequence"]==1 and
                v.digest(self.q)==first["request_sha256"] and self.seq==first["sequence"] and
                v.sha(self.report)==first["native_sha256"]==host["answer"]["native_sha256"]
                and self.ctx==self.verifier["Session"] and
                self.en["challenge"]==self.authority["Challenge"] and
                v.sha(src.bytes("e10-broker/enrollment.json"))==full["enrollment_sha256"],
                "inconsistent first request")
        self.baseline()

    def baseline(self):
        v.check(self.status["signature_verified"] is True and self.status["valid"] is True
                and self.status["authorized_and_compliant"] is True and self.status["reason"]=="grant",
                "adverse comparator")
        v.check(cryptographic_identity(self.bundle,self.expected,self.authority)==self.point_hex,
                "assignment comparator")
        v.native(self.obj,self.point,self.ctx,self.en["binding"],self.seq,self.previous)
        validate_identity(self.obj,self.ctx,self.en["binding"])
        check_companion(self.en,self.point_hex,self.recipient,self.q,self.q,self.report,self.sig,self.proof)
        self.companion(self.en,self.q)
        for k in ("OverallToken","DeviceToken"):
            self.gpu(k,self.received)
        v.check(assess(self.s,self.status,v.epoch(self.s["signature"]["issuedAt"]))=="T.conforming",
                "nonconforming baseline")

    def companion(self,en,q):
        self.point.verify(v.un64(self.sig),v.companion(en,q,self.seq,self.report),
                          ec.ECDSA(hashes.SHA256()))

    def pending(self,expected):
        return check_companion(self.en,self.point_hex,self.recipient,self.q,expected,
                               self.report,self.sig,self.proof)

    def gpu(self,name,at):
        return verify_gpu(self.bundle[name],self.verifier,self.en["challenge"],at)


def evaluate(x,other):
    results = {}
    def row(case,ok,*cofail,unsupported=False):
        v.check(case not in results and case in CASES,"unplanned comparison")
        results[case] = dict(outcome=("unsupported" if unsupported else "rejected") if ok else "unexpected",
                             cofailures=list(cofail))
    # No certificate is replaced by another claim. Only the certification signature is removed.
    b = copy.deepcopy(x.bundle)
    b["TPM"]["CertSignature"] = ""
    row("uncertified",expect_rejection(lambda:cryptographic_identity(b,x.expected,x.authority)))
    p = copy.deepcopy(x.expected)
    digest = bytearray(v.un64(p["Verifier"]["PCRComposite"]))
    v.check(len(digest)==32,"PCR size")
    digest[0] ^= 1
    p["Verifier"]["PCRComposite"] = v.base64.b64encode(digest).decode()
    row("unapproved_boot",expect_rejection(lambda:cryptographic_identity(x.bundle,p,x.authority),
                                              ValueError,"certification or PCR"))
    at = x.received+61
    co = []
    rejected = []
    for field in ("OverallToken","DeviceToken"):
        claims = v.strict(decode(x.bundle[field].split(".")[1]))
        v.check(at-claims["iat"]>60,"age contrast too small")
        if at>=claims["exp"]:
            co.append("overall_expired" if field=="OverallToken" else "device_expired")
        rejected.append(expect_rejection(lambda:x.gpu(field,at),ValueError,"NRAS claim"))
    row("stale_gpu",all(rejected),*co)

    en = dict(x.en,session=dict(x.ctx,ID=different(x.ctx["ID"])))
    row("cross_session",expect_rejection(lambda:x.companion(en,x.q)), "request_session_disagrees")
    for case,(key,error) in FIELDS.items():
        value = x.ctx[key]
        if key=="Generation":
            value += 1
        elif key=="Cgroup":
            value = str(int(value)+1)
        else:
            value = different(value)
        ctx = dict(x.ctx,**{key:value})
        mismatch = expect_rejection(lambda:validate_identity(x.obj,ctx,x.en["binding"]),ValueError,
                                    "native binding" if key=="Node" else error)
        invalid = expect_rejection(lambda:x.companion(dict(x.en,session=ctx),x.q))
        row(case,mismatch and invalid,* (["companion_signature"] if invalid else []))
    p = copy.deepcopy(x.expected)
    uid = p["Mapping"]["GPU"]
    v.check(uid.startswith("GPU-"),"GPU identity format")
    p["Mapping"]["GPU"] = "GPU-"+different(uid[4:])
    row("unassigned_gpu",expect_rejection(lambda:cryptographic_identity(x.bundle,p,x.authority),
                                          ValueError,"context mismatch"),"assignment_digest")
    v.check(other.recipient!=x.recipient and isinstance(other.recipient_key,rsa.RSAPublicKey),
            "second recipient required")
    rejected = expect_rejection(lambda:other.recipient_key.verify(v.un64(x.proof),v.wire(x.q),
                                                                   v.pss(),hashes.SHA256()))
    row("wrong_recipient",rejected and v.sha(v.un64(other.recipient))!=x.ctx["Recipient"],
        "recipient_commitment")
    alt = dict(x.q,nonce=different(x.q["nonce"]))
    wrong = expect_rejection(lambda:x.pending(alt),ValueError,"unexpected request")
    signature = expect_rejection(lambda:x.companion(x.en,alt))
    possession = expect_rejection(lambda:x.recipient_key.verify(v.un64(x.proof),v.wire(alt),
                                                               v.pss(),hashes.SHA256()))
    row("wrong_challenge",wrong and signature and possession,"companion_signature","recipient_proof")
    obj = copy.deepcopy(x.obj)
    original = bytearray.fromhex(x.s["signature"]["signature"])
    original[31] ^= 1
    obj["status"]["signature"]["signature"] = original.hex()
    v.check(v.payload(obj)==v.payload(x.obj),"signature changed payload")
    row("bad_signature",expect_rejection(lambda:v.native(obj,x.point,x.ctx,x.en["binding"],x.seq,x.previous)))
    for case,expected in [("stale_sequence",dict(x.q,sequence=x.q["sequence"]+1)),
                          ("wrong_lot",dict(x.q,lot=2))]:
        row(case,expect_rejection(lambda:x.pending(expected),ValueError,"unexpected request"))

    # No synthetic re-signing. An altered status cannot demonstrate an authenticated incomplete T.
    obj = copy.deepcopy(x.obj)
    obj["status"]["conformance"]="incomplete"
    damaged = expect_rejection(lambda:v.native(obj,x.point,x.ctx,x.en["binding"],x.seq,x.previous),
                               ValueError,"native digest or signature format")
    row("incomplete",damaged,"signed_payload_digest_mismatch",unsupported=True)
    age_at = v.epoch(x.s["lastHeartbeat"])+16
    co = []
    if not 0<=age_at-v.epoch(x.s["signature"]["issuedAt"])<=15:
        co.extend(["report_age","gpu_report_age"])
    if age_at>v.epoch(x.s["signature"]["expiresAt"]):
        co.append("report_expired")
    if not 0<=age_at-v.epoch(x.s["lastAuthorizationSync"])<=15:
        co.append("authorization_age")
    row("expired",assess(x.s,x.status,age_at)=="T.stale",*co)
    v.check(tuple(results)==CASES,"contrast inventory")
    return results


def aggregate(items,partial=False):
    v.check(2<=len(items)<=10 and (partial or len(items)==10),"need ten closed positive Pods")
    names = {p.cohort for p in items}
    v.check(len(names)==1 and names.issubset(COHORTS),"mixed or unknown cohort")
    name = next(iter(names))
    nums = {p.number for p in items}
    v.check(len(nums)==len(items) and nums.issubset(set(range(1,11))), "overlap or unexpected slot")
    for getter in (lambda x:x.ctx["UID"],lambda x:x.en["challenge"],lambda x:x.ctx["Nonce"],
                   lambda x:x.ctx["Recipient"],lambda x:x.ctx["Assignment"],lambda x:x.en["binding"],
                   lambda x:x.q["nonce"]):
        v.check(len({getter(p) for p in items})==len(items),"reused enrollment or request")
    ordered = sorted(items,key=lambda p:p.number)
    rows = [evaluate(x,ordered[(i+1)%len(items)]) for i,x in enumerate(ordered)]
    report = []
    total = collections.Counter()
    for case in CASES:
        counts = collections.Counter(r[case]["outcome"] for r in rows)
        co = collections.Counter(c for r in rows for c in r[case]["cofailures"])
        total.update(counts)
        report.append(dict(case=case,family="quality" if case in ("expired","incomplete") else "binding",
            method=METHODS[case],comparisons=len(rows),rejected=counts["rejected"],
            unsupported=counts["unsupported"],unexpected=counts["unexpected"],
            cofailures=dict(co),with_cofailures=sum(bool(r[case]["cofailures"]) for r in rows)))
    return dict(schema=f"rg-e10-{name.lower()}-contrasts/v1",historical_only=True,may_release=False,
                planned_positive_pods=10,distinct_positive_pods=len(items),
                complete_positive_cohort=(len(items)==10),initial_platform_contexts=len(items),
                first_signed_guard_challenges=len(items),new_hardware_runs=0,live_hardware_denials=0,
                independent_physical_negative_trials=0,keys_released=0,
                authenticated_incomplete_reports=0,observations=report,totals=dict(total))


cohort = aggregate  # Retain the original Q7 Python entry point.


def run(paths,out,pin_file=None,partial=False,cohort="Q7"):
    v.check(cohort in COHORTS,"unknown cohort")
    v.check(2<=len(paths)<=10 and (partial or len(paths)==10),"invalid input count")
    v.check(all(out.resolve()!=p.resolve() and p.resolve() not in out.resolve().parents for p in paths),
            "output directory cannot be part of a capsule")
    pins = v.strict(pin_file.read_bytes()) if pin_file else None
    pods = [First(path,pins,cohort) for path in paths]
    summary = aggregate(pods,partial)
    summary["external_hash_pins_supplied"] = pins is not None
    summary["trust_basis"] = ("provided_command_and_enrollment_pins_and_archived_platform_signatures"
                               if pins is not None else "archived_platform_signatures_and_recorded_public_keys")
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    with (out/"summary.json").open("xb") as f:
        f.write(v.wire(summary)+b"\n")
    import csv
    fields = ("family","case","method","comparisons","rejected","unexpected","unsupported","with_cofailures")
    with (out/"conditions.csv").open("x",encoding="utf-8",newline="") as f:
        csvout = csv.DictWriter(f,fieldnames=fields,extrasaction="ignore",lineterminator="\n")
        csvout.writeheader()
        csvout.writerows(summary["observations"])
    return summary


if __name__=="__main__":
    cli = argparse.ArgumentParser(description="Aggregate one cohort of offline cryptographic contrasts")
    cli.add_argument("--cohort",choices=COHORTS,default="Q7")
    cli.add_argument("--out",required=True,type=Path)
    cli.add_argument("--pins",type=Path)
    cli.add_argument("--allow-partial",action="store_true")
    cli.add_argument("pods",nargs="+",type=Path)
    args = cli.parse_args()
    try:
        result = run(args.pods,args.out,args.pins,args.allow_partial,cohort=args.cohort)
    except Exception as exc:
        # Never print an archived path, identifier, signature or unsupported field value.
        print("Closed-capsule replay failed:",type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(result["totals"],sort_keys=True))
    raise SystemExit(2 if result["totals"].get("unexpected") else 0)
