"""Optional replay of archived signatures. No access to an attestation service."""
import base64
from pathlib import Path
import sys
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from negative import cryptographic_identity, check, sha, strict, raw


def decode(token):
    binary = base64.b64decode(token+"="*(-len(token)%4),altchars=b"-_",validate=True)
    check(base64.urlsafe_b64encode(binary).decode().rstrip("=")==token,"JWT encoding")
    return binary


def verify_gpu(compact,verifier,nonce,at):
    a,b,c = compact.split(".")
    header,body = strict(decode(a)),strict(decode(b))
    sig = decode(c)
    check(header["alg"]==verifier["Algorithm"]=="ES384" and header["kid"]==verifier["KeyID"]
          and len(sig)==96,"unexpected GPU issuer key")
    pub = serialization.load_der_public_key(raw(verifier["GPUKeyDER"]))
    check(isinstance(pub,ec.EllipticCurvePublicKey) and isinstance(pub.curve,ec.SECP384R1),
          "GPU issuer curve")
    der = utils.encode_dss_signature(int.from_bytes(sig[:48],"big"),int.from_bytes(sig[48:],"big"))
    pub.verify(der,(a+"."+b).encode(),ec.ECDSA(hashes.SHA384()))
    check(body["iss"]=="https://nras.attestation.nvidia.com" and body["eat_nonce"]==nonce
          and 0<=at-body["iat"]<=60 and body["nbf"]<=at<body["exp"],"NRAS claim")
    return body


def validate(src,record):
    b = src.obj("bundle")
    a,p = src.obj("external"),src.obj("expected")
    check(sha(src.bytes("bundle"))==record["enrollment"]["evidence"],"platform bundle digest")
    check(cryptographic_identity(b,p,a)==record["point"],"certified point mismatch")
    v = p["Verifier"]
    f = src.obj("nras/fixture.json")
    check(f["Device"]==b["DeviceToken"] and f["Overall"]==b["OverallToken"] and
          f["Nonce"]==a["Challenge"] and f["DER"]==v["GPUKeyDER"] and f["UEID"]==v["UEID"],
          "NRAS inputs mismatch")
    at = f["ReceivedMS"]/1000
    top = verify_gpu(b["OverallToken"],v,a["Challenge"],at)
    dev = verify_gpu(b["DeviceToken"],v,a["Challenge"],at)
    check(top["submods"]=={"GPU-0":["DIGEST",["SHA-256",sha(b["DeviceToken"].encode())]]}
          and top["x-nvidia-overall-att-result"] is True and dev["ueid"]==v["UEID"]
          and dev["x-nvidia-gpu-driver-version"]==v["Driver"]
          and dev["x-nvidia-gpu-vbios-version"]==v["VBIOS"],"signed GPU identity")
