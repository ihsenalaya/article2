"""Offline-only representative samples. Simulated trust anchors are not hardware."""
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,ec,ed25519,rsa,utils

import compare as c
from compare import v
from native import countersign_bytes
from test_verify import sign_native, e10_channel, w


def compact(d):
    return json.dumps(d,separators=(",",":")).encode()


def b64(d):
    return base64.b64encode(d).decode()


def enc(d):
    return base64.urlsafe_b64encode(d).decode().rstrip("=")


def derkey(k):
    return b64(k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))


def token(k,claims):
    msg = enc(v.wire(dict(kid="test",alg="ES384")))+"."+enc(v.wire(claims))
    r,s = utils.decode_dss_signature(k.sign(msg.encode(),ec.ECDSA(hashes.SHA384())))
    return msg+"."+enc(r.to_bytes(48,"big")+s.to_bytes(48,"big"))


class TestContrasts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.ak = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.vcek = ec.generate_private_key(ec.SECP384R1())
        cls.gpu = ec.generate_private_key(ec.SECP384R1())
        cls.cmd = ed25519.Ed25519PrivateKey.generate()
        cls.signer = ec.generate_private_key(ec.SECP256R1())
        cls.point = cls.signer.public_key().public_bytes(serialization.Encoding.X962,
                                                         serialization.PublicFormat.UncompressedPoint)
        cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"test-only")])
        now = datetime.now(timezone.utc)
        cert = x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(
            cls.vcek.public_key()).serial_number(7).not_valid_before(now-timedelta(days=1)).not_valid_after(
            now+timedelta(days=1)).sign(cls.vcek,hashes.SHA384())
        cls.vcek_bytes = cert.public_bytes(serialization.Encoding.DER)
        cls.pods = [cls.build(i) for i in range(1,11)]
        cls.q8 = [cls.build(i,"Q8") for i in range(1,11)]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def build(cls,k,cohort="Q7"):
        root = cls.base/cohort/str(k)
        def put(name,obj):
            f = root/name
            f.parent.mkdir(parents=True,exist_ok=True)
            data = obj if isinstance(obj,bytes) else v.wire(obj)
            f.write_bytes(data)
            return data
        def h(label):
            return v.sha((cohort+"."+str(k)+"."+label).encode())
        prover = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        recipient = derkey(prover)
        rows = [dict(lot=i,arm="guard") for i in range(1,11)]
        spec = dict(uid_slot=f"D1-{cohort}-valid-{k:02d}",parent=f"D1-F-valid-{k:02d}",phase="functional",
                    engine="vllm",rows=rows)
        if cohort=="Q8":
            spec["previous_epoch"] = f"D1-Q7-valid-{k:02d}"
        uid = f"abcd1234-2222-1234-1234-{k+(100 if cohort=='Q8' else 0):012d}"
        mapping = dict(Node="lab",GPU="GPU-12345678-2222-3333-4444-123456789012",UID=uid,
                     Cgroup=str(200+k),Image=h("image"),Model=h("model"),VM="test-vm",UEID="unit")
        area = b"unit\0\x20"+cls.point[1:33]+b"\0\x20"+cls.point[33:]
        ctx = dict(ID="synthetic",Nonce=h("nonce"),Decision=h("D"),Policy=h("P"),Node="lab",UID=uid,
                 Cgroup=mapping["Cgroup"],Generation=1,KeyName="000b"+v.sha(area),
                 Recipient=v.sha(v.un64(recipient)),GPU=mapping["GPU"],Assignment=v.sha(compact(mapping)),
                 Image=mapping["Image"],Model=mapping["Model"])
        challenge = v.sha(compact(dict(Domain="RuntimeGuard/session/v1",Session=ctx)))
        fields = dict(iss="https://nras.attestation.nvidia.com",iat=100,nbf=100,exp=400,eat_nonce=challenge)
        device = token(cls.gpu,dict(fields,ueid="unit",**{"x-nvidia-gpu-driver-version":"unit",
                                                      "x-nvidia-gpu-vbios-version":"unit"}))
        top = token(cls.gpu,dict(fields,submods={"GPU-0":["DIGEST",["SHA-256",v.sha(device.encode())]]},
                                 **{"x-nvidia-overall-att-result":True}))
        claims = {"vm-configuration":{"vmUniqueId":"test-vm","secure-boot":True,"tpm-enabled":True},
                 "keys":[dict(kid="HCLAkPub",e="AQAB",kty="RSA",key_ops=["sign"],
                    n=enc(cls.ak.public_key().public_numbers().n.to_bytes(256,"big")))]}
        value = compact(claims)
        hdr = bytearray(1236)
        hdr[:4] = b"HCLA"
        hdr[8:12]=(len(hdr)+len(value)).to_bytes(4,"little")
        hdr[1228:1232]=(1).to_bytes(4,"little")
        hdr[1232:1236]=len(value).to_bytes(4,"little")
        hdr[112:144] = hashlib.sha256(value).digest()
        r,s = utils.decode_dss_signature(cls.vcek.sign(bytes(hdr[32:704]),ec.ECDSA(hashes.SHA384())))
        hdr[704:776],hdr[776:848] = r.to_bytes(72,"little"),s.to_bytes(72,"little")
        pcr = bytes(32)
        tpm = dict(Public=b64(area))
        for kind,name,key in ((0x8017,"Certify","CertSignature"),(0x8018,"Quote","QuoteSignature")):
            body = bytes.fromhex("ff544347")+kind.to_bytes(2,"big")+b"\0\0\0\x20"+bytes.fromhex(challenge)
            body += bytes.fromhex(ctx["KeyName"]) if kind==0x8017 else b"\0\x20"+pcr
            tpm[name] = b64(body)
            tpm[key] = b64(cls.ak.sign(body,padding.PKCS1v15(),hashes.SHA256()))
        request = dict(Lot=1,Sequence=1,Nonce=h("anchor"))
        bundle = dict(HCL=b64(bytes(hdr)+value),VCEK=b64(cls.vcek_bytes),OverallToken=top,DeviceToken=device,TPM=tpm)
        evidence = v.sha(put("bundle",compact(bundle)))
        binding = v.sha(compact(dict(Domain="RuntimeGuard/T-binding/v1",Session=ctx,TPM=tpm,
                      CPU=v.sha(compact([bundle["HCL"],bundle["VCEK"]])),
                      GPU=v.sha(compact([top,device])),Request=request)))
        en = dict(session=ctx,binding=binding,challenge=challenge,evidence=evidence)
        vf = dict(Session=ctx,VM="test-vm",UEID="unit",Measurement=b64(bytes(48)),PCRComposite=b64(pcr),
                  Request=request,Algorithm="ES384",KeyID="test",GPUKeyDER=derkey(cls.gpu),Driver="unit",VBIOS="unit")
        put("expected",compact(dict(Verifier=vf,Mapping=mapping)))
        put("external",dict(Challenge=challenge,Binding=binding,Assignment=ctx["Assignment"],KeyName=ctx["KeyName"],
                           Session="synthetic",Evidence=evidence,may_release=False))
        put("nras/fixture.json",dict(Overall=top,Device=device,Nonce=challenge,DER=vf["GPUKeyDER"],
                                   UEID="unit",ReceivedMS=102000))
        put("pod-record",dict(uid=uid,node="lab"))
        put("active",dict(metadata=dict(generation=1),spec=dict(enforcementMode="enforce",binding=dict(podUID=uid),
                  derivation=dict(policyHash=h("P"),decisionHash=h("D"))),status=dict(appliedCgroupIDs=[ctx["Cgroup"]])))
        put("corroborated",dict(cuda_nvml_assignment=True))
        put("removed-00.json",{})
        put("removed-01.json",{})
        put("comparison.json",dict(numerical_controls=4))
        put("e10-broker/enrollment.json",dict(session="synthetic",point=cls.point.hex(),
                  signer=v.SIGNER,recipient=recipient,enrollment=en))
        expected = dict(session="synthetic",e10=dict(recipient=recipient,schedule=rows,deadline=2000000000))
        put("e10-broker/schedule.json",dict(plan=expected["e10"],rows=rows))
        put("transaction/expected",expected)
        put("transaction/spec",spec)
        put("transaction/enrolled",dict(recipient=recipient,uid=uid,session="synthetic"))
        put("transaction/verifier-pub",cls.cmd.public_key().public_bytes(serialization.Encoding.Raw,
                                                                 serialization.PublicFormat.Raw))
        put("result",dict(engine="vllm",simulation=True))
        user = w.Recipient(expected,cls.cmd.public_key(),prover,lambda docs,ids:[dict(id=i) for i in ids])
        frames = [user.ready(dict(engine="vllm",simulation=True))]
        def send(name,data):
            put("transaction/tx-"+name,data)
            frames.append(user.step(data))
        def recv(i):
            return put(f"transaction/rx-{i:04d}",frames[i])
        channel = e10_channel.ControllerChannel(expected,cls.cmd,send,recv)
        put("transaction/ready",channel.ready())
        boxes = {}
        previous = ""
        for n in range(1,11):
            stamp = "2026-12-18T10:00:00Z"
            policy = dict(name="p",namespace="test")
            sig = dict(algorithm="ecdsa-p256-sha256",keyIdentifier="signer",issuedAt=stamp,
                       expiresAt="2026-12-18T10:00:20Z")
            status = dict(decisionID="D",podUID=uid,monitorID="signer",cgroupID=ctx["Cgroup"],
                          policyGeneration=1,decisionHash=h("D"),policyHash=h("P"),conformance="conform",
                          evidenceMode="real",agentIntegrity=dict(digestVerified=True,imageDigest="sha256:x"),
                          evidenceSequence=n,previousEvidenceDigest=previous,monitorEpoch="one",
                          lastHeartbeat=stamp,hookSetDigest="h",trustBinding=binding,signature=sig,
                          authorizationState="authorized",lastAuthorizationSync=stamp,
                          behavior=dict(execAllowed=4))
            item = sign_native(dict(spec=dict(nodeName="lab",policyRef=policy,targetRef=policy),status=status),
                               cls.signer)
            previous = sig["payloadDigest"]
            for mode in ("prepared","published"):
                raw = put(f"archive/{uid}/{n:020d}.{mode}.json",item)
            prefix = f"e10-broker/{n-1:03d}"
            put(f"transaction/begin-{n:02d}",dict(row=rows[n-1],tip=n,sha=v.sha(raw)))
            put(prefix+".reserved",dict(arm="guard",lot=n,native_tip=v.sha(raw),profile="p"))
            docs = [dict(id=h(f"{n}:{i}"),text="fixture") for i in range(10)]
            aad = dict(ids=[doc["id"] for doc in docs],batch=n)
            test_key,iv = bytes([n])*32,bytes([n])*12
            cipher = w.AESGCM(test_key).encrypt(iv,w.wire(docs),w.wire(aad))
            box = boxes[str(n)] = dict(aad=aad,data=b64(iv+cipher))
            q = dict(session="synthetic",arm="guard",lot=n,sequence=n,nonce=h("request-"+str(n)),box_digest=w.sha(box))
            put(prefix+".request",q)
            proof = channel.recipient_proof(w.wire(q))
            put(prefix+".possession",dict(signature=proof))
            der = cls.signer.sign(countersign_bytes(en,raw,q),ec.ECDSA(hashes.SHA256()))
            put(f"e10-broker/host-{n-1:03d}.json",dict(input=dict(Request=q,ReportSequence=n),
                     answer=dict(signature=b64(der),native_sha256=v.sha(raw)),start_ns=1,end_ns=2,profile="p"))
            wrap = prover.public_key().encrypt(test_key,w.oaep(q))
            reply = dict(id=w.sha(q),verdict=dict(valid=True,authorized_and_compliant=True,reason="grant",
                         report_sequence=n,signature_verified=True),wrapped=b64(wrap),delivered=True)
            put(prefix+".reply",dict(reply=reply))
            put(f"transaction/batch-{n:02d}",dict(data=channel.deliver(q,reply,box)))
        put("e10-broker/guard-encrypted.json",boxes)
        put("transaction/close",channel.close())
        return root

    def test_ten_contexts(self):
        result = c.run(self.pods,self.base/"out")
        self.assertEqual(result["schema"],"rg-e10-q7-contrasts/v1")
        self.assertEqual(result["totals"],{"rejected":170,"unsupported":10})
        self.assertEqual(result["distinct_positive_pods"],10)
        self.assertEqual(result["live_hardware_denials"],0)
        self.assertEqual(len(result["observations"]),18)
        self.assertTrue(all(x["comparisons"]==10 for x in result["observations"]))
        self.assertEqual(result["observations"][-1]["with_cofailures"],10)
        for f in (self.base/"out").iterdir():
            self.assertNotIn(b"abcd1234",f.read_bytes())
            self.assertNotIn(b"Q7-valid",f.read_bytes())

    def test_missing_and_duplicate(self):
        with self.assertRaises(ValueError):
            c.run(self.pods[:-1],self.base/"wrong")
        with self.assertRaises(ValueError):
            c.run([self.pods[0],self.pods[0]],self.base/"duplicate",partial=True)

    def test_q8_cli_and_order(self):
        destination = self.base/"q8-out"
        result = subprocess.run([sys.executable,"-B",str(c.HERE/"compare.py"),"--cohort","Q8",
                                 "--out",str(destination),*[str(p) for p in reversed(self.q8)]],
                                capture_output=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stderr)
        summary = v.strict((destination/"summary.json").read_bytes())
        self.assertEqual(summary["schema"],"rg-e10-q8-contrasts/v1")
        self.assertTrue(summary["complete_positive_cohort"])
        self.assertEqual(summary["totals"],{"rejected":170,"unsupported":10})
        self.assertEqual(summary["new_hardware_runs"],0)
        for f in destination.iterdir():
            self.assertNotIn(b"Q8-valid",f.read_bytes())
            self.assertNotIn(b"Q7-valid",f.read_bytes())

    def test_q8_wrong_or_missing_lineage(self):
        file = self.q8[0]/"transaction/spec"
        original = file.read_bytes()
        try:
            for key,wrong in [("previous_epoch",None),("previous_epoch","D1-Q7-valid-02"),
                              ("previous_epoch","D1-Q8-valid-01"),("parent","D1-F-valid-02"),
                              ("uid_slot","D1-Q8-valid-00"),("uid_slot","D1-Q8-valid-11")]:
                with self.subTest(key=key,wrong=wrong):
                    spec = v.strict(original)
                    if wrong is None:
                        del spec[key]
                    else:
                        spec[key] = wrong
                    file.write_bytes(v.wire(spec))
                    with self.assertRaises(ValueError):
                        c.First(self.q8[0],cohort="Q8")
        finally:
            file.write_bytes(original)

    def test_mixed_cohorts_and_default(self):
        with self.assertRaises(ValueError):
            c.First(self.q8[0])
        for name,paths in [("Q7",[self.pods[0],self.q8[1]]),("Q8",[self.q8[0],self.pods[1]])]:
            out = self.base/("mixed-"+name)
            with self.assertRaises(ValueError):
                c.run(paths,out,partial=True,cohort=name)
            self.assertFalse(out.exists())
        items = [c.First(self.pods[0]),c.First(self.q8[1],cohort="Q8")]
        with self.assertRaises(ValueError):
            c.cohort(items,partial=True)

    def test_q8_partial_and_bad_cohort(self):
        result = c.run(self.q8[:2],self.base/"q8-partial",partial=True,cohort="Q8")
        self.assertFalse(result["complete_positive_cohort"])
        self.assertEqual(result["distinct_positive_pods"],2)
        self.assertEqual(result["schema"],"rg-e10-q8-contrasts/v1")
        with self.assertRaises(ValueError):
            c.run(self.q8,self.base/"unknown",cohort="Q9")

    def test_partial(self):
        result = c.run(self.pods[:2],self.base/"partial",partial=True)
        self.assertFalse(result["complete_positive_cohort"])
        self.assertEqual(result["totals"]["unsupported"],2)

    def test_no_default_positive_on_tamper(self):
        file = self.pods[0]/"e10-broker/host-000.json"
        wire = file.read_bytes()
        try:
            item = v.strict(wire)
            item["answer"]["signature"]=b64(b"corrupted")
            file.write_bytes(v.wire(item))
            with self.assertRaises(v.InvalidSignature):
                c.First(self.pods[0])
        finally:
            file.write_bytes(wire)


if __name__=="__main__":
    unittest.main()
