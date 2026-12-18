"""D1 non-granting verification of sealed, completed captures.

The process opens no socket, database of keys, guest channel, signing key or
delivery API. It uses only historic signed bytes and pinned verification tools.
No replay row is a new physical Pod, attestation, request or model output.
"""
import argparse
import base64
import collections
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

BASE = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(BASE/"E10-local-20261218-C1"), str(BASE/"H100-R3-20261217")]
from native import PIN, reports, check_companion, validate_identity, sha, review9
from common import canon, digest, raw, check
GPU_CHECKER = "629a889cffd740e335a7b61193c53e46a33028ab82b865bd749fbabb0b40cfa8"
strict = reports.strict
stamp = review9.historical


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def read(path):
    check(not path.is_symlink() and path.is_file(), "not a regular input")
    return strict(path.read_bytes())


def changed(hexstr):
    return ("0" if hexstr[0] != "0" else "1")+hexstr[1:]


class Journal:
    """Exclusive and append-only. A failed operation leaves its reservation visible."""
    def __init__(self, path):
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.file = path/"negative-ledger.jsonl"
        self.last = "0"*64
        self.ids = set()
        self.tally = collections.Counter()
        self.by_case = collections.Counter()

    def append(self, value):
        row = dict(value, previous=self.last, historical_only=True, physical_runs=0, may_release=False)
        payload = canon(row)
        with open(os.open(self.file, os.O_CREAT|os.O_APPEND|os.O_WRONLY, 0o600),"ab") as f:
            f.write(payload+b"\n")
            f.flush()
            os.fsync(f.fileno())
        self.last = sha(payload)

    def test(self, case, source, method, operation):
        ident = digest([case, source, method])
        check(ident not in self.ids, "duplicate replay")
        self.ids.add(ident)
        fields = dict(case=case, source_sha256=source, method=method, replay_id=ident)
        self.append(dict(fields, state="reserved"))
        try:
            result = operation()
            state = result.pop("state","rejected")
            check(state in ("rejected","diagnostic","missing","unexpected"), "unknown outcome")
        except Exception as exc:
            self.append(dict(fields,state="error",error_type=type(exc).__name__))
            raise
        self.append(dict(fields, state=state, **result))
        self.tally[state] += 1
        self.by_case[(case,state)] += 1


def native(exe, point, binding, report, policy, now):
    with tempfile.TemporaryDirectory() as work:
        d = Path(work)
        ev, p = d/"T", d/"P"
        ev.write_bytes(report)
        p.write_bytes(policy)
        result = review9.review_one(exe, ev, p, point, binding, now)
    check(result["exit_code"] in (0,1) and result["valid"] == (result["exit_code"] == 0),
          "native verifier process status")
    return result


def cryptographic_identity(bundle, expected, authority):
    """Check VCEK signature, HCL claims, both AK signatures and TPM challenge.

    Historical VCEK trust derives from the prior authenticated enrollment.
    There is no fresh certificate-status lookup or hardware qualification.
    """
    v, m = expected["Verifier"], expected["Mapping"]
    ctx, tpm = v["Session"], bundle["TPM"]
    challenge = sha(wire(dict(Domain="RuntimeGuard/session/v1",Session=ctx)))
    check(authority["Challenge"] == challenge and authority["Session"] == ctx["ID"]
          and authority["KeyName"] == ctx["KeyName"] and authority["may_release"] is False
          and sha(wire(m)) == ctx["Assignment"] == authority["Assignment"], "context mismatch")
    check(all(ctx[k] == m[k] for k in ("GPU","UID","Node","Cgroup","Image","Model")) and
          m["VM"] == v["VM"] and m["UEID"] == v["UEID"], "allocation mismatch")
    hcl = raw(bundle["HCL"])
    word = lambda i:int.from_bytes(hcl[i:i+4],"little")
    check(hcl[:4] == b"HCLA" and word(8)==len(hcl) and word(1232)==len(hcl)-1236, "HCL")
    snp = hcl[32:1216]
    vcek = x509.load_der_x509_certificate(raw(bundle["VCEK"])).public_key()
    rs = [int.from_bytes(snp[i:i+72],"little") for i in (672,744)]
    vcek.verify(utils.encode_dss_signature(*rs), snp[:672], ec.ECDSA(hashes.SHA384()))
    claims = hcl[1236:]
    h = {1:hashlib.sha256, 2:hashlib.sha384, 3:hashlib.sha512}[word(1228)]
    check(h(claims).digest().ljust(64,b"\0")==snp[80:144] and raw(v["Measurement"])==snp[144:192],
          "SNP claims or measurement")
    data = strict(claims)
    cfg = data["vm-configuration"]
    check(cfg["secure-boot"] is True and cfg["tpm-enabled"] is True and cfg["vmUniqueId"]==v["VM"],
          "HCL VM")
    jwk, = [k for k in data["keys"] if k["kid"]=="HCLAkPub"]
    check(jwk["e"]=="AQAB" and jwk["kty"]=="RSA" and jwk["key_ops"]==["sign"], "AK parameters")
    n = int.from_bytes(base64.urlsafe_b64decode(jwk["n"]+"==="),"big")
    ak = rsa.RSAPublicNumbers(65537,n).public_key()
    check(ak.key_size in (2048,3072,4096), "AK size")
    for key, sig, kind in (("Certify","CertSignature",0x8017), ("Quote","QuoteSignature",0x8018)):
        body = raw(tpm[key])
        ak.verify(raw(tpm[sig]), body, padding.PKCS1v15(), hashes.SHA256())
        index = 8+int.from_bytes(body[6:8],"big")
        check(body[:4]==bytes.fromhex("ff544347") and int.from_bytes(body[4:6],"big")==kind and
              body[index:index+2]==b"\x00\x20" and body[index+2:index+34].hex()==challenge,
              "TPM record mismatch")
    point = raw(tpm["Public"])
    check("000b"+sha(point)==ctx["KeyName"] and bytes.fromhex(ctx["KeyName"]) in raw(tpm["Certify"])
          and raw(tpm["Quote"]).endswith(b"\0\x20"+raw(v["PCRComposite"])), "certification or PCR")
    check(point[-68:-66]==point[-34:-32]==b"\0\x20", "P256 coordinates")
    public = (b"\x04"+point[-66:-34]+point[-32:]).hex()
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),bytes.fromhex(public))
    basis = dict(Domain="RuntimeGuard/T-binding/v1",Session=ctx,TPM=tpm,
                 CPU=sha(wire([bundle["HCL"],bundle["VCEK"]])),
                 GPU=sha(wire([bundle["OverallToken"],bundle["DeviceToken"]])),Request=v["Request"])
    check(sha(wire(basis))==authority["Binding"],"TPM binding")
    return public


def platform_controls(trial, gpu, output):
    p, b, auth = read(trial/"expected"), read(trial/"bundle"), read(trial/"external")
    check(sha((trial/"bundle").read_bytes())==auth["Evidence"], "platform evidence drift")
    v, ctx = p["Verifier"], p["Verifier"]["Session"]
    source = auth["Evidence"]
    point = cryptographic_identity(b,p,auth)
    def substitute(case, path, value):
        def run():
            q = copy.deepcopy(p)
            owner = q
            for key in path[:-1]:
                owner = owner[key]
            owner[path[-1]] = value
            try:
                cryptographic_identity(b,q,auth)
            except ValueError as exc:
                return dict(altered_input=digest(q), expected_field=".".join(path), reason=str(exc))
            return dict(state="unexpected",altered_input=digest(q))
        output.test(case,source,"negative-enrollment-pin",run)
    substitute("unapproved_boot",("Verifier","PCRComposite"),
               base64.b64encode(bytes.fromhex(changed(raw(v["PCRComposite"]).hex()))).decode())
    substitute("unassigned_gpu",("Mapping","GPU"),"GPU-"+changed(ctx["GPU"][4:]))
    substitute("cross_session",("Verifier","Session","ID"),ctx["ID"]+"-replay")
    def uncertified():
        # Remove the certification, preserving every other byte of the input.
        other = copy.deepcopy(b)
        other["TPM"]["CertSignature"] = ""
        try:
            cryptographic_identity(other,p,auth)
        except InvalidSignature:
            return dict(altered_input=digest(other),reason="missing AK certification")
        return dict(state="unexpected")
    output.test("uncertified",source,"removed-certification",uncertified)
    fixture = trial/"nras/fixture.json"
    f = read(fixture)
    check(f["Device"]==b["DeviceToken"] and f["Overall"]==b["OverallToken"] and
          f["Nonce"]==auth["Challenge"] and f["DER"]==v["GPUKeyDER"] and f["UEID"]==v["UEID"],
          "NRAS inputs")
    replay = subprocess.run([gpu,fixture],capture_output=True,timeout=8)
    check(not replay.returncode, "NRAS verifier")
    result = strict(replay.stdout)
    check(result["profile_consistent_at_receipt"] is True and result["may_release"] is False and
          result["historical_only"] is True,"NRAS baseline")
    for case, reason in (("stale_gpu","stale_after_61_seconds"),("wrong_challenge","wrong_challenge")):
        output.test(case,source,"replay-nras",lambda:dict(
            state="rejected" if reason in result["rejected"] else "unexpected",
            reason=reason, baseline_and_controls_sha256=sha(replay.stdout)))
    return point


def evidence_controls(w, exe, point, report, row, output):
    policy = (w/"active").read_bytes()
    item = strict(report)
    v = read(w/"expected")["Verifier"]
    ctx, binding = v["Session"],read(w/"external")["Binding"]
    s = validate_identity(item,ctx,binding)
    ref = stamp(s["signature"]["issuedAt"])
    source = sha(report)
    baseline = native(exe,point,binding,report,policy,ref)
    check(source==row["sha256"] and row["valid"] is True and baseline["valid"] and
          baseline["signature_verified"] and baseline["authorized_and_compliant"] and
          row["verification"]["output_sha256"]==baseline["output_sha256"], "missing positive comparator")
    def altered(case, field, target, key, required, *, invalid_signature=False, diagnostic=False):
        def run():
            obj = strict(report if target=="T" else policy)
            owner = obj
            for k in field[:-1]:
                owner = owner[k]
            owner[field[-1]] = key
            new = wire(obj)
            r = native(exe,point,binding,new if target=="T" else report,
                       new if target=="P" else policy,ref)
            ok = (not r["valid"] and r["signature_verified"] is (not invalid_signature)
                  and required in r["failed_checks"])
            return dict(state=("diagnostic" if diagnostic else "rejected") if ok else "unexpected",
                        changed_field=target+"."+".".join(field), altered_sha256=sha(new),
                        original_verdict_sha256=baseline["output_sha256"], verification=r)
        output.test(case,source,"verify-evidence",run)
    altered("wrong_d",["spec","derivation","decisionHash"],"P",changed(s["decisionHash"]),"decision-hash")
    altered("wrong_p",["spec","derivation","policyHash"],"P",changed(s["policyHash"]),"policy-hash")
    altered("wrong_generation",["metadata","generation"],"P",ctx["Generation"]+1,"policy-generation")
    altered("wrong_uid",["spec","binding","podUID"],"P",changed(ctx["UID"]),"pod-uid")
    altered("wrong_node",["spec","binding","nodeIdentity"],"P",ctx["Node"]+"-replay","node-identity")
    altered("bad_signature",["status","signature","signature"],"T",changed(s["signature"]["signature"]),
            "signature",invalid_signature=True)
    altered("incomplete",["status","conformance"],"T","incomplete","observation-completeness",
            invalid_signature=True,diagnostic=True)
    def wrong_leaf():
        altered_ctx = dict(ctx,Cgroup=str(int(ctx["Cgroup"])+1))
        try:
            validate_identity(item,altered_ctx,binding)
        except ValueError as exc:
            check(str(exc)=="cgroupID","unexpected leaf failure")
            return dict(reason="cgroupID",altered_input=digest(altered_ctx))
        return dict(state="unexpected")
    output.test("wrong_cgroup",source,"C2.validate_identity",wrong_leaf)
    def expired():
        age = stamp(s["lastHeartbeat"])+16
        verdict = native(exe,point,binding,report,policy,age)
        expected = not verdict["valid"] and verdict["signature_verified"] and (
            "monitor-heartbeat-fresh" in verdict["failed_checks"])
        return dict(state="rejected" if expected else "unexpected",verification=verdict,
                    heartbeat_age_seconds=16,additional_failures=[
                        x for x in verdict["failed_checks"] if x!="monitor-heartbeat-fresh"])
    output.test("expired",source,"verify-evidence-historical-clock",expired)


def companion_controls(folder, point, req_num, report, output):
    f = folder/f"{req_num:03}"
    q = read(f.with_suffix(".request"))
    host = read(folder/f"host-{req_num:03}.json")
    pop = read(f.with_suffix(".possession"))["signature"]
    enrollment = read(folder/"enrollment.json")
    en, key = enrollment["enrollment"], enrollment["recipient"]
    check(point==enrollment["point"] and q["arm"]=="guard" and
          host["input"]["Request"]==q and host["answer"]["native_sha256"]==sha(report) and
          host["input"]["ReportSequence"]==strict(report)["status"]["evidenceSequence"],
          "wrong signed request")
    signature = host["answer"]["signature"]
    check(check_companion(en,point,key,q,q,report,signature,pop)==digest(q), "companion comparator")
    source = digest(q)
    def test(name, expected, pending, reason):
        def run():
            try:
                check_companion(expected,point,key,q,pending,report,signature,pop)
            except ValueError as exc:
                check(str(exc)==reason, "different failure")
                return dict(reason=reason,altered_input=digest([expected,pending]),report_sha256=sha(report))
            return dict(state="unexpected")
        output.test(name,source,"C2.check_companion",run)
    test("wrong_recipient",dict(en,session=dict(en["session"],Recipient=changed(en["session"]["Recipient"]))),
         q,"recipient")
    test("wrong_lot",en,dict(q,lot=q["lot"]%10+1),"unexpected request")
    # Keep the original signed request; the pending sequence has advanced.
    test("stale_sequence",en,dict(q,sequence=q["sequence"]+1),"unexpected request")


def run(archive, expected_sha, binaries, out, scope="A11"):
    check(__debug__ and scope in ("A11","D1"), "unsupported replay")
    review = archive/"review-all.json"
    check(sha(review.read_bytes())==expected_sha, "unsealed review")
    check(archive.resolve() not in out.resolve().parents and archive.resolve()!=out.resolve(),
          "archive must be read-only")
    exe, gpu = binaries/"verify-evidence", binaries/"replay-nras"
    check(sha(exe.read_bytes())==PIN and sha(gpu.read_bytes())==GPU_CHECKER, "untrusted binary")
    output = Journal(out)
    output.append(dict(state="opened",scope=scope,review_sha256=expected_sha,
                       verifier_sha256=PIN, nras_sha256=GPU_CHECKER))
    # Rerun the exact historical verifier before selecting any comparisons.
    data = review9.audit_run(archive,exe)
    check(data==read(review),"review drift")
    used = set()
    captures = positives = requests = 0
    for trial in data:
        if not trial["reports"]:
            continue
        w = archive/trial["trial"]
        check(w.resolve().parent==archive.resolve() and not w.is_symlink(),"invalid Pod path")
        ctx = read(w/"verifier")["Session"]
        uid = ctx["UID"]
        check(uid not in used, "duplicate Pod")
        used.add(uid)
        point = platform_controls(w,gpu,output)
        captures += 1
        table = {r["sequence"]:r for r in trial["reports"]}
        folder = w/"e10-broker"
        signed = {}
        if scope=="D1" and folder.is_dir():
            for f in sorted(folder.glob("host-*.json")):
                h = read(f)
                seq = h["input"]["ReportSequence"]
                check(seq not in signed and seq in table, "unmatched signed tip")
                signed[seq] = int(f.stem.split("-")[1])
        for n, row in table.items():
            raw_report = (w/"archive"/uid/f"{n:020d}.published.json").read_bytes()
            if n in signed:
                companion_controls(folder,point,signed[n],raw_report,output)
                requests += 1
            if row["valid"] and row["compliant"] and row["verified_live"]:
                evidence_controls(w,exe,point,raw_report,row,output)
                positives += 1
            elif row["conformance"]=="incomplete":
                v = row["verification"]
                output.test("incomplete",sha(raw_report),"authentic-native-incomplete",
                       lambda:dict(state="rejected" if v["signature_verified"] and not v["valid"]
                       and "observation-completeness" in v["failed_checks"] else "unexpected",verification=v))
    check(sha(review.read_bytes())==expected_sha and captures>0 and positives>0,"empty or changed archive")
    summary = dict(archive_scope=scope, historical_only=True, physical_runs=0, keys_released=0,
        verified_positive_reports=positives, platform_contexts=captures, signed_guard_requests=requests,
        totals=dict(output.tally), replay_sha256=output.last, by_case=[
            dict(case=k[0],state=k[1],count=v) for k,v in sorted(output.by_case.items())],
        missing=[name for name in ("incomplete","wrong_recipient","wrong_lot","stale_sequence")
                 if not output.by_case[(name,"rejected")]])
    with (out/"summary.json").open("xb") as f:
        f.write(canon(summary)+b"\n")
    return summary


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("archive",type=Path)
    p.add_argument("review_sha256")
    p.add_argument("binaries",type=Path)
    p.add_argument("out",type=Path)
    p.add_argument("--scope",choices=["A11","D1"],default="A11")
    args=p.parse_args()
    result=run(args.archive,args.review_sha256,args.binaries,args.out,args.scope)
    print(canon(result).decode())
    if result["totals"].get("unexpected"):
        raise SystemExit(2)
