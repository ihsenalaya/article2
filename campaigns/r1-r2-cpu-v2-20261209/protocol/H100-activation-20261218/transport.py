"""Two pinned transport identities. No admission signing or T key material."""
import datetime as dt, json, os, sys, hashlib
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

def issue(csr,path):
    os.umask(0o077)
    request=x509.load_pem_x509_csr(csr)
    if not request.is_signature_valid or not isinstance(request.public_key(),Ed25519PublicKey):
        raise ValueError("unapproved request")
    if request.subject!=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"h0-relay")]):
        raise ValueError("foreign request")
    path.mkdir(mode=0o700)
    now=dt.datetime.now(dt.timezone.utc)
    ca=Ed25519PrivateKey.generate()
    server=Ed25519PrivateKey.generate()
    name=lambda text:x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,text)])
    issuer=name("RuntimeGuard H0 A2 transport")
    def make(public,cn,usage=None):
        b=(x509.CertificateBuilder().subject_name(cn).issuer_name(issuer)
            .serial_number(x509.random_serial_number()).public_key(public)
            .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=not usage,path_length=None if usage else 0),True))
        if usage:
            b=b.add_extension(x509.ExtendedKeyUsage([usage]),True)
        if usage==x509.oid.ExtendedKeyUsageOID.SERVER_AUTH:
            b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName("h0-verifier.invalid")]),False)
        return b.sign(ca,None)
    root=make(ca.public_key(),issuer)
    controller=make(server.public_key(),name("h0-verifier.invalid"),x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
    guest=make(request.public_key(),request.subject,x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
    def digest(cert):
        return hashlib.sha256(cert.public_bytes(ser.Encoding.DER)).hexdigest()
    for filename,cert in (("controller-ca.pem",root),("relay.pem",guest),("controller.pem",controller)):
        (path/filename).write_bytes(cert.public_bytes(ser.Encoding.PEM))
    (path/"controller.key").write_bytes(server.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
    (path/"relay.json").write_text(json.dumps(dict(address="127.0.0.1",port=19443,
        server_name="h0-verifier.invalid",server_cert_sha256=digest(controller))))
    (path/"client.sha256").write_text(digest(guest)+"\n")
    # The CA key is intentionally not persisted. No general issuing authority remains.

if __name__=="__main__":
    issue(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2]))
