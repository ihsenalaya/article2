"""Linux loopback tests. Synthetic cgroup, authority and attestation, real TLS and R5."""
import copy
import datetime as dt
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import relay

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "H100-R5-20261217"))
import startup


def new_cert(d, name, issuer=None, purpose=None):
    key = Ed25519PrivateKey.generate()
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    signer = issuer[0] if issuer else key
    root = issuer[1].subject if issuer else subject
    template = (x509.CertificateBuilder().subject_name(subject).issuer_name(root)
                .serial_number(x509.random_serial_number()).public_key(key.public_key())
                .not_valid_before(now - dt.timedelta(minutes=1))
                .not_valid_after(now + dt.timedelta(minutes=10))
                .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), True))
    if issuer:
        template = (template.add_extension(x509.ExtendedKeyUsage([purpose]), True)
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False))
    cert = template.sign(signer, None)
    (d / name).write_bytes(cert.public_bytes(ser.Encoding.PEM))
    if issuer:
        (d / (name + ".key")).write_bytes(key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    return key, cert


class Authority(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            with self.server.tls.wrap_socket(self.request, server_side=True) as stream:
                req = relay.frame(stream, time.monotonic() + 3)
                data = self.server.case.answer(req)
                if data:
                    stream.sendall(data)
        except (ValueError, OSError):
            pass  # The calling hook must independently reject the closed channel.


class Gate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.d = d = Path(temp.name)
        ca = new_cert(d, "ca")
        server_cert = new_cert(d, "verifier.test", ca, x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)[1]
        new_cert(d, "client", ca, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
        cls.client = relay.tls(d / "ca", d / "client", d / "client.key")
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), Authority)
        ctx = cls.server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(d / "ca"))
        ctx.load_cert_chain(str(d / "verifier.test"), str(d / "verifier.test.key"))
        cls.cfg = dict(address="127.0.0.1", server_name="verifier.test", port=cls.server.server_address[1],
                       server_cert_sha256=relay.digest(server_cert.public_bytes(ser.Encoding.DER)))
        thread = threading.Thread(target=cls.server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.shutdown)

    def setUp(self):
        self.server.case = self
        self.key = Ed25519PrivateKey.generate()
        self.pin = dict(action="H0-vllm", session="local-test", uid="fake-uid", image="1"*64,
                        model="2"*64, deadline=int(time.time())+50,
                        release_key=self.key.public_key().public_bytes_raw().hex(),
                        assignment_key="3"*64, decision_key="4"*64)
        self.ob = dict(boot="synthetic", pid=os.getpid(), leaf=45,
                       process_start_ticks=1, container_id="5"*64)
        self.marker = self.d / self._testMethodName
        self.tx = relay.Transaction(self.pin, self.cfg.copy(), self.client)
        self.seen = []
        self.reason = ""

    def answer(self, req):
        self.seen.append(req["stage"])
        now = int(time.time())
        confirm = req["stage"] == "confirm"
        identity = dict(uid=self.pin["uid"], image=self.pin["image"], model=self.pin["model"],
                        generation=1, decision="6"*64, policy="7"*64, assignment="8"*64,
                        evidence="9"*64, tpm_binding="a"*64, maps="b"*64)
        b = dict(request=req, action="H0-vllm", issued=now, expires=now+12, binding=identity,
                 nonce_consumed=confirm, decision_key=self.pin["decision_key"],
                 assignment_key=self.pin["assignment_key"])
        for flag in ("provisional_deny signed_d verified_p effective_enforce map_readback agent_live "
                     "tpm_certified assignment_verified protected_shutdown immutable_model cc_on "
                     "attestation_fresh no_loss native_hooks").split():
            b[flag] = True
        if confirm:
            if self.reason == "no_response":
                return None
            if self.reason == "missing_tpm":
                del b["tpm_certified"]
            if self.reason == "policy":
                identity["generation"] += 1
            if self.reason == "expired":
                b.update(issued=now-20, expires=now-10)
            if self.reason == "foreign_nonce":
                req["nonce"] = "0"*64
            if self.reason == "duplicate":
                return b'{"a":1,"a":2}\n'
            if self.reason in b:
                b[self.reason] = False
        sig = self.key.sign(startup.DOMAIN + startup.wire(b)).hex()
        if confirm and self.reason == "forged":
            sig = "0"*128
        return startup.wire(dict(body=b, signature=sig)) + b"\n"

    def ask(self, req, timeout):
        pid = os.getpid()
        req = copy.deepcopy(req)
        if req["stage"] == "confirm":
            if self.reason == "peer_change":
                pid += 1
            if self.reason == "leaf_change":
                req["observed"]["leaf"] += 1
            if self.reason == "broken_link":
                req["previous"] = "0"*64
        client, host = socket.socketpair()
        with client, host:
            client.sendall(startup.wire(req) + b"\n")
            self.tx.exchange(host, pid)
            return relay.frame(client, time.monotonic() + min(timeout, 2))

    def try_start(self):
        # The real /proc reader cannot validate a fictitious K3s leaf on this host.
        with patch.object(relay, "observe") as observed:
            startup.wait_for_release(self.pin, self.ob.copy, self.ask)
            self.assertEqual(observed.call_count, 4)
        subprocess.run([sys.executable, "-IB", "-c",
                        "import sys;open(sys.argv[1],'xb').close()", str(self.marker)], check=True)

    def test_allowed(self):
        self.try_start()
        self.assertEqual(self.seen, ["prepare", "confirm"])
        self.assertTrue(self.marker.exists())
        self.assertIsNone(self.tx.stage)

    def test_local_rejection(self):
        with self.assertRaises(ValueError):
            relay.observe(self.ob)
        with self.assertRaises(ValueError):
            relay.endpoint(dict(self.cfg, address="169.254.169.254"))
        with self.assertRaises(ValueError):
            relay.Transaction(dict(self.pin, action="E10"), self.cfg, self.client)
        with self.assertRaises(ValueError):
            relay.Transaction(dict(self.pin, deadline=0), self.cfg, self.client)
        with self.assertRaises(ValueError):
            relay.unique([("port", 1), ("port", 2)])
        a, b = socket.socketpair()
        with a, b:
            if os.getuid() != 0:
                with self.assertRaises(ValueError):
                    relay.peer(b)
            else:
                self.assertEqual(relay.peer(b), os.getpid())
            a.sendall(b"x"*relay.LIMIT)
            with self.assertRaises(ValueError):
                relay.frame(b, time.monotonic() + 2)


def negative(name):
    def run(self):
        self.reason = name
        if name == "no_client_cert":
            self.tx.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.tx.context.load_verify_locations(cafile=str(self.d / "ca"))
        if name == "wrong_cert":
            self.tx.cfg["server_cert_sha256"] = "0"*64
        if name == "wrong_name":
            self.tx.cfg["server_name"] = "other.test"
        if name == "timeout":
            self.tx.end = time.monotonic()
        expected = 0 if name in ("no_client_cert", "wrong_cert", "wrong_name", "timeout") else (
            1 if name in ("peer_change", "leaf_change", "broken_link") else 2)
        with self.assertRaises((InvalidSignature, ValueError, OSError, KeyError)):
            self.try_start()
        self.assertEqual(self.seen, ["prepare", "confirm"][:expected])
        self.assertIsNone(self.tx.stage)
        self.assertFalse(self.marker.exists())
    return run


for case in ("no_client_cert wrong_cert wrong_name timeout peer_change leaf_change broken_link "
             "forged expired foreign_nonce policy duplicate missing_tpm no_response signed_d verified_p "
             "map_readback effective_enforce agent_live assignment_verified nonce_consumed no_loss "
             "cc_on immutable_model provisional_deny native_hooks attestation_fresh protected_shutdown").split():
    setattr(Gate, "test_stop_" + case, negative(case))

if __name__ == "__main__":
    unittest.main(verbosity=2)
