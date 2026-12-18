"""Derive enrollment pins from a previously recorded, externally authenticated MAA record.
This is a continuity reference only. Neither current revocation status nor a fresh quote."""
import base64,hashlib,json,re,sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa

def need(ok):
    if not ok:
        raise ValueError("unapproved historical CPU reference")

def dec(x):
    return base64.urlsafe_b64decode(x+"===")

def pins(token,jwks,vm,then,product):
    issuer="https://sharedeus2.eus2.attest.azure.net"
    h,p,s=token.split(".")
    head=json.loads(dec(h))
    need(head["alg"]=="RS256" and head["jku"]==issuer+"/certs")
    k,=[i for i in jwks["keys"] if i["kid"]==head["kid"] and i["alg"]=="RS256" and i["kty"]=="RSA"]
    cert=x509.load_der_x509_certificate(base64.b64decode(k["x5c"][0]))
    public=cert.public_key()
    need(isinstance(public,rsa.RSAPublicKey) and public.key_size>=2048
         and public.public_numbers().n==int.from_bytes(dec(k["n"]),"big")
         and public.public_numbers().e==int.from_bytes(dec(k["e"]),"big"))
    public.verify(dec(s),(h+"."+p).encode(),padding.PKCS1v15(),hashes.SHA256())
    doc=json.loads(dec(p))
    need(doc["iss"]==issuer and doc["nbf"]<=then+3 and 0<=then+3-doc["iat"]<=180 and doc["exp"]>then
         and doc["x-ms-azurevm-vmid"].lower()==vm.lower())
    tee=doc["x-ms-isolation-tee"]
    cfg=tee["x-ms-runtime"]["vm-configuration"]
    need(tee["x-ms-attestation-type"]=="sevsnpvm" and tee["x-ms-sevsnpvm-is-debuggable"] is False
         and tee["x-ms-sevsnpvm-migration-allowed"] is False and cfg["secure-boot"] is True
         and cfg["tpm-enabled"] is True and cfg["vmUniqueId"].lower()==vm.lower())
    key,=[k for k in tee["x-ms-runtime"]["keys"] if k["kid"]=="HCLAkPub"]
    need(key["kty"]=="RSA" and key["key_ops"]==["sign"] and key["e"]=="AQAB")
    der=rsa.RSAPublicNumbers(65537,int.from_bytes(dec(key["n"]),"big")).public_key().public_bytes(
        serialization.Encoding.DER,serialization.PublicFormat.PKCS1)
    values=doc["x-ms-azurevm-attested-pcr-values"]
    chain=[base64.b64decode(values["pcr"+str(i)],validate=True) for i in (0,2,4,7)]
    need(all(len(x)==32 for x in chain) and product in ("Milan","Genoa"))
    measure=tee["x-ms-sevsnpvm-launchmeasurement"].lower()
    need(re.fullmatch("[0-9a-f]{96}",measure))
    return dict(VM=cfg["vmUniqueId"],Product=product,Measurement=measure,AKHash=hashlib.sha256(der).hexdigest(),
                Composite=hashlib.sha256(b"".join(chain)).hexdigest())

if __name__=="__main__":
    # Inputs and output all belong on the independent control host.
    tok,keys,identity,ts,cpu=sys.argv[1:]
    print(json.dumps(pins(json.loads(Path(tok).read_bytes())["token"],json.loads(Path(keys).read_bytes()),
          Path(identity).read_text().strip(),float(ts),cpu)))
