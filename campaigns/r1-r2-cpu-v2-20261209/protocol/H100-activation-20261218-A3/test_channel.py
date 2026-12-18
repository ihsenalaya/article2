"""No cloud, GPU, admission, signing keys on disk outside a temporary fixture."""
import concurrent.futures
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time
import unittest
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE), str(HERE.parent/"H100-activation-20261218"), str(HERE.parent/"H100-R7-20261217/relay")]
from device_authority import exchange
import controller_transport as channel
import transport
import relay

class Channel(unittest.TestCase):
    def run_pair(self,case):
        with tempfile.TemporaryDirectory() as td, socket.socket() as server, concurrent.futures.ThreadPoolExecutor(1) as pool:
            client=Ed25519PrivateKey.generate()
            key=Ed25519PrivateKey.generate()
            name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"h0-relay")])
            csr=x509.CertificateSigningRequestBuilder().subject_name(name).sign(client,None)
            cred=Path(td)/"test"
            transport.issue(csr.public_bytes(ser.Encoding.PEM),cred)
            (cred/"client.key").write_bytes(client.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version=ssl.TLSVersion.TLSv1_3
            tls.verify_mode=ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=str(cred/"controller-ca.pem"))
            tls.load_cert_chain(str(cred/"controller.pem"),str(cred/"controller.key"))
            peer=(cred/"client.sha256").read_text().strip()
            server.bind(("127.0.0.1",0))
            server.listen(1)
            cfg=dict(address="127.0.0.1",port=server.getsockname()[1],server_name="h0-verifier.invalid",
                server_cert_sha256=channel.sha(x509.load_pem_x509_certificate((cred/"controller.pem").read_bytes()).public_bytes(ser.Encoding.DER)))
            context=relay.tls(cred/"controller-ca.pem",cred/"relay.pem",cred/"client.key")
            ob=dict(leaf=101,pid=22)
            end=int(time.time())+10
            if case=="wrong-peer":
                peer="0"*64
            job=pool.submit(exchange,server,tls,peer,channel.receive,cred,"mock",ob,"H0-device-positive",key,{},end)
            prior=None
            for stage in ("prepare","confirm"):
                request=dict(stage=stage,session="mock",observed=ob,nonce="1"*64,previous=prior)
                if stage=="confirm" and case=="wrong-leaf":
                    request["observed"]=dict(ob,leaf=102)
                if stage=="confirm" and case=="replay":
                    request["previous"]=None
                try:
                    msg=relay.forward(cfg,context,request,time.monotonic()+3)
                except (ValueError,ConnectionError,ssl.SSLError):
                    job.result()
                    raise
                key.public_key().verify(bytes.fromhex(msg["signature"]),relay.DOMAIN+relay.wire(msg["body"]))
                self.assertEqual(msg["body"]["request"],request)
                self.assertFalse(msg["body"]["may_launch_model"] or msg["body"]["may_release_key"])
                prior=channel.sha(relay.wire(msg))
            self.assertEqual(prior,job.result())
    def test_device_only(self):
        self.run_pair("ok")
    def test_wrong_leaf(self):
        with self.assertRaisesRegex(ValueError,"device-only"):
            self.run_pair("wrong-leaf")
    def test_replay(self):
        with self.assertRaisesRegex(ValueError,"device-only"):
            self.run_pair("replay")
    def test_wrong_peer(self):
        with self.assertRaisesRegex(ValueError,"device-only"):
            self.run_pair("wrong-peer")
    def test_no_model(self):
        with self.assertRaisesRegex(ValueError,"device-only"):
            exchange(None,None,None,None,None,None,None,"H0-vllm",None,None,None)

if __name__=="__main__":
    unittest.main(verbosity=2)
