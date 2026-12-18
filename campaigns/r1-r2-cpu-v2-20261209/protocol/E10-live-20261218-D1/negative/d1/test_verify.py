"""Synthetic-only tests. The recipient and command framing use the D1 codecs."""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
import verify as v
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,ec,rsa,utils

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"app"))
import e10_channel
import e10_workload as w
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"E10-local-20261218-C1"))
from native import countersign_bytes


def b64(data):
    return w.b64(data)


def sign_native(obj,k):
    payload = v.payload(obj)
    der = k.sign(v.T_DOMAIN+payload,ec.ECDSA(hashes.SHA256()))
    r,s = utils.decode_dss_signature(der)
    obj["status"]["signature"].update(signature="%064x%064x"%(r,min(s,v.ORDER-s)),
                                        payloadDigest=v.sha(payload))
    return obj


class Capsule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.command = ed25519.Ed25519PrivateKey.generate()
        cls.prover = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.signer = ec.generate_private_key(ec.SECP256R1())
        cls.point = cls.signer.public_key().public_bytes(serialization.Encoding.X962,
                                                         serialization.PublicFormat.UncompressedPoint).hex()
        cls.public = cls.command.public_key().public_bytes(serialization.Encoding.Raw,
                                                            serialization.PublicFormat.Raw)
        cls.uid = "abcd1234-1234-1234-1234-123456789012"

    def put(self,name,obj,ordered=False):
        f = self.root/name
        f.parent.mkdir(parents=True,exist_ok=True)
        data = obj if type(obj) is bytes else (
               json.dumps(obj,separators=(",",":")).encode() if ordered else v.wire(obj))
        f.write_bytes(data)
        return data

    def get(self,name):
        return v.strict((self.root/name).read_bytes())

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        now = int(time.time())
        key = w.spki(self.prover)
        paired = self._testMethodName=="test_control_pair"
        refusal = self._testMethodName=="test_signed_refusal"
        rows = ([dict(lot=8,arm="control"),dict(lot=8,arm="guard")] if paired else
                [dict(lot=i,arm="guard") for i in (1,2)])
        slot = dict(uid_slot="synthetic",phase="functional",engine="vllm",rows=rows)
        challenge = dict(ID="offline",UID=self.uid,Node="sim",Cgroup="213",Generation=1,
                         Nonce="a"*64,Decision="1"*64,Policy="2"*64,GPU="test",Assignment="3"*64,
                         Recipient=v.sha(v.un64(key)),KeyName="000b"+"b"*64)
        nonce = v.sha(json.dumps(dict(Domain="RuntimeGuard/session/v1",Session=challenge),
                                separators=(",",":")).encode())
        en = dict(session=challenge,binding="4"*64,challenge=nonce,evidence="5"*64)
        deadline = now+100
        expected = dict(session="offline",e10=dict(recipient=key,deadline=deadline,schedule=rows))
        self.put("transaction/spec",slot)
        self.put("transaction/expected",expected)
        self.put("transaction/enrolled",dict(session="offline",recipient=key,uid=self.uid))
        self.put("transaction/verifier-pub",self.public)
        self.put("expected",dict(Verifier=dict(Session=challenge)),ordered=True)
        self.put("external",dict(Challenge=nonce,Binding=en["binding"],Assignment=challenge["Assignment"],
                 KeyName=challenge["KeyName"],Session="offline",Evidence=en["evidence"],may_release=False))
        self.put("pod-record",dict(uid=self.uid,node="sim"))
        self.put("active",dict(metadata=dict(generation=1),spec=dict(enforcementMode="enforce",
                 binding=dict(podUID=self.uid),derivation=dict(policyHash="2"*64,decisionHash="1"*64)),
                 status=dict(appliedCgroupIDs=["213"])))
        self.put("removed-00.json",{})
        self.put("removed-01.json",{})
        self.put("corroborated",dict(cuda_nvml_assignment=True))
        self.put("comparison.json",dict(numerical_controls=4))
        self.pin = v.sha(self.put("e10-broker/enrollment.json",dict(session="offline",point=self.point,
                 recipient=key,signer=v.SIGNER,enrollment=en)))
        self.put("e10-broker/schedule.json",dict(plan=expected["e10"],rows=rows))
        self.put("result",dict(engine="vllm",simulation=True))
        user = w.Recipient(expected,self.command.public_key(),self.prover,lambda docs,ids:[dict(id=k) for k in ids])
        frames = [user.ready(self.get("result"))]
        def send(name,data):
            self.put("transaction/tx-"+name,data)
            frames.append(user.step(data))
        def recv(i):
            return self.put(f"transaction/rx-{i:04d}",frames[i])
        channel = e10_channel.ControllerChannel(expected,self.command,send,recv)
        self.put("transaction/ready",channel.ready())
        previous = ""
        boxes = {}
        for n in (1,2):
            arm = rows[n-1]["arm"]
            lot = rows[n-1]["lot"]
            seq = 1 if paired else n
            denied = refusal and n==2
            stamp = "2026-12-18T10:00:00Z"
            policy = dict(name="p",namespace="test")
            sig = dict(algorithm="ecdsa-p256-sha256",keyIdentifier="signer",issuedAt=stamp,
                       expiresAt="2026-12-18T10:00:20Z")
            status = dict(decisionID="D",podUID=self.uid,monitorID="signer",cgroupID="213",
                          policyGeneration=1,decisionHash="1"*64,policyHash="2"*64,
                          conformance="violation" if denied else "conform",
                          evidenceMode="real",agentIntegrity=dict(digestVerified=True,imageDigest="sha256:x"),
                          evidenceSequence=n,previousEvidenceDigest=previous,monitorEpoch="one",
                          lastHeartbeat=stamp,hookSetDigest="h",trustBinding="4"*64,signature=sig,
                          authorizationState="authorized",lastAuthorizationSync=stamp,
                          behavior=dict(execAllowed=4))
            item = sign_native(dict(spec=dict(nodeName="sim",policyRef=policy,targetRef=policy),status=status),
                               self.signer)
            previous = sig["payloadDigest"]
            for mode in ("prepared","published"):
                raw = self.put(f"archive/{self.uid}/{n:020d}.{mode}.json",item)
            prefix = f"e10-broker/{n-1:03d}"
            self.put(f"transaction/begin-{n:02d}",dict(row=rows[n-1],tip=n,sha=v.sha(raw)))
            self.put(prefix+".reserved",dict(arm=arm,lot=lot,native_tip=v.sha(raw),profile="p"))
            docs = [dict(id=v.sha(f"{lot}:{i}".encode()),text="dummy") for i in range(10)]
            aad = dict(ids=[doc["id"] for doc in docs],batch=lot)
            test_key,iv = bytes([n])*32,bytes([n])*12
            cipher = w.AESGCM(test_key).encrypt(iv,w.wire(docs),w.wire(aad))
            box = boxes.setdefault(arm,{})[str(lot)] = dict(aad=aad,data=b64(iv+cipher))
            q = dict(session="offline",arm=arm,lot=lot,sequence=seq,nonce=str(n)*64,box_digest=w.sha(box))
            self.put(prefix+".request",q)
            proof = channel.recipient_proof(w.wire(q))
            self.put(prefix+".possession",dict(signature=proof))
            if arm=="guard":
                der = self.signer.sign(countersign_bytes(en,raw,q),ec.ECDSA(hashes.SHA256()))
                self.put(f"e10-broker/host-{n-1:03d}.json",dict(input=dict(Request=q,ReportSequence=n),
                         answer=dict(signature=b64(der),native_sha256=v.sha(raw)),start_ns=1,end_ns=2,profile="p"))
            reply = dict(id=w.sha(q),verdict=dict(valid=True,authorized_and_compliant=not denied,
                         reason="T.violation" if denied else "grant",signature_verified=arm=="guard"),delivered=not denied)
            if arm=="guard":
                reply["verdict"]["report_sequence"] = n
            else:
                reply["verdict"]["scope"] = "recipient-and-decision-only"
            if not denied:
                reply["wrapped"] = b64(self.prover.public_key().encrypt(test_key,w.oaep(q)))
            self.put(prefix+".reply",dict(reply=reply))
            self.put(f"transaction/batch-{n:02d}",dict(data=channel.deliver(q,reply,box)))
        for arm,catalog in boxes.items():
            self.put(f"e10-broker/{arm}-encrypted.json",catalog)
        self.put("transaction/close",channel.close())

    def test_signed_transcript(self):
        r = v.replay(self.root,v.sha(self.public),self.pin)
        self.assertEqual((r["signed_commands"],r["signed_responses"],r["outputs"]),(5,6,20))
        self.assertTrue(r["externally_pinned"])
        self.assertEqual(r["companion_signatures"],2)
        self.assertTrue(all(n==2 for n in r["failed_substitutions"].values()))

    def test_control_pair(self):
        r = v.replay(self.root)
        self.assertEqual((r["control_rows"],r["companion_signatures"],r["outputs"]),(1,1,20))

    def test_signed_refusal(self):
        r = v.replay(self.root)
        self.assertTrue(r["refused"])
        self.assertEqual(r["outputs"],10)
        self.assertFalse(r["observations"][-1]["authorized_and_compliant"])

    def test_corrupted_native(self):
        for kind in ("published","prepared"):
            name = f"archive/{self.uid}/{1:020d}.{kind}.json"
            obj = self.get(name)
            obj["status"]["behavior"]["execAllowed"] += 1
            self.put(name,obj)
        with self.assertRaises(ValueError):
            v.replay(self.root)

    def test_frame_damage(self):
        for mask in ("transaction/rx-0001","transaction/tx-*-1.json","e10-broker/host-000.json"):
            file, = self.root.glob(mask)
            old = file.read_bytes()
            obj = v.strict(old)
            obj.get("answer",obj)["signature"] = b64(b"broken")
            file.write_bytes(v.wire(obj))
            with self.assertRaises(v.InvalidSignature):
                v.replay(self.root)
            file.write_bytes(old)

    def test_reject_partial_or_repeated(self):
        with self.assertRaises(ValueError):
            v.replay(self.root,"0"*64)
        f = self.root/"transaction/rx-9999"
        f.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            v.replay(self.root)
        f.unlink()
        (self.root/"transaction/close").unlink()
        with self.assertRaises(FileNotFoundError):
            v.replay(self.root)

    def test_wrong_challenge(self):
        q = self.get("e10-broker/000.request")
        self.put("e10-broker/001.request",q)
        with self.assertRaises(ValueError):
            v.replay(self.root)

    def test_expired_or_wrong_gpu_claim(self):
        from platform_check import verify_gpu
        import base64
        enc = lambda a:base64.urlsafe_b64encode(a).decode().rstrip("=")
        k = ec.generate_private_key(ec.SECP384R1())
        pub = k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        vf = dict(GPUKeyDER=b64(pub),KeyID="sim",Algorithm="ES384")
        header = enc(v.wire(dict(kid="sim",alg="ES384")))
        body = enc(v.wire(dict(iat=75,nbf=75,exp=400,eat_nonce="challenge",
                               iss="https://nras.attestation.nvidia.com")))
        sig = k.sign((header+"."+body).encode(),ec.ECDSA(hashes.SHA384()))
        r,s = utils.decode_dss_signature(sig)
        token = ".".join([header,body,enc(r.to_bytes(48,"big")+s.to_bytes(48,"big"))])
        self.assertEqual(verify_gpu(token,vf,"challenge",80)["iat"],75)
        for nonce,t in [("changed",80),("challenge",136)]:
            with self.assertRaises(ValueError):
                verify_gpu(token,vf,nonce,t)


if __name__=="__main__":
    unittest.main()
