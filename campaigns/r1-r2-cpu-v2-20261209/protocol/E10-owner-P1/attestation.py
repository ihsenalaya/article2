"""Verify separately presented AMD/vTPM and NVIDIA evidence for E10-P1.

A trusted collector supplies the outstanding session and issuance time. The
verifier consumes only the family bytes presented for that request and a
separately provisioned trust baseline. It has no evidence store or network
client. It never authorizes a workload. The agent compares the observations
to its signed model policy. Never bootstrap trust from a submitted bundle.

The binary checks and challenge order follow the pinned N10 verifier. A VM
proof includes a signed HCL/SNP report binding the AK and a nonce-bound AK
certification and quote. A GPU proof includes two signed NRAS tokens. A
GPU-only result cannot establish joint placement or TPM certification.
"""
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import struct
import warnings

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa, utils
from cryptography.utils import CryptographyDeprecationWarning

SESSION_ORDER = ("ID Nonce Decision Policy Node UID Cgroup Generation KeyName "
                 "Recipient GPU Assignment Image Model")
MAP_ORDER = "VM UEID GPU Node UID Boot Container Cgroup Name PodSpecHash Image Model RuntimeClass PID"
TPM_ORDER = "Public Certify CertSignature Quote QuoteSignature"
FAMILIES = ("vm", "gpu")
LIMIT = 8 * 1024 * 1024
HEX = re.compile("[0-9a-f]{64}")


class Invalid(ValueError):
    """No private value is included in validation failures."""


class AcquisitionError(RuntimeError):
    """A missing file or unreadable source is never a deliberate omission."""


def need(condition):
    if not condition:
        raise Invalid("evidence rejected")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(obj, *, canon=False):
    return json.dumps(obj, sort_keys=canon, separators=(",", ":"), allow_nan=False).encode()


def fixed(obj, keys):
    order = keys.split()
    need(isinstance(obj, dict) and set(obj) == set(order))
    return {k: obj[k] for k in order}


def strict(data):
    def pairs(xs):
        need(len(dict(xs)) == len(xs))
        return dict(xs)
    need(type(data) is bytes and 0 < len(data) <= LIMIT)
    return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda _: need(False))


def raw(f):
    need(f.is_file() and not f.is_symlink() and f.resolve() == f.absolute()
         and 0 < f.stat().st_size <= LIMIT)
    return f.read_bytes()


def obj(f):
    return strict(raw(f))


def dec(s):
    return base64.b64decode(s, validate=True)


def b64u(s):
    b = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    need(base64.urlsafe_b64encode(b).decode().rstrip("=") == s)
    return b


def pair(data):
    left, right = data[:len(data)//2], data[len(data)//2:]
    return utils.encode_dss_signature(int.from_bytes(left, "big"), int.from_bytes(right, "big"))


def challenge(session):
    """N10 Go-compatible field order, compact ASCII JSON and SHA-256."""
    ctx = fixed(session, SESSION_ORDER)
    need(type(ctx["Generation"]) is int and ctx["Generation"] > 0)
    need(all(isinstance(ctx[k], str) and ctx[k] and ctx[k].isascii()
             and not re.search(r"[<>&\x00-\x1f]", ctx[k])
             for k in ctx if k != "Generation"))
    need(all(HEX.fullmatch(ctx[k]) for k in
             ("Nonce", "Decision", "Policy", "Recipient", "Assignment", "Image", "Model")))
    need(re.fullmatch(r"[1-9][0-9]*", ctx["Cgroup"]))
    need(re.fullmatch("000b[0-9a-f]{64}", ctx["KeyName"]))
    return sha(wire(dict(Domain="RuntimeGuard/session/v1", Session=ctx)))


def _pub(jwk):
    need(jwk["kty"] == "EC" and jwk["crv"] == "P-384")
    need(jwk.get("alg", "ES384") == "ES384" and jwk.get("use", "sig") == "sig")
    x, y = (int.from_bytes(b64u(jwk[k]), "big") for k in ("x", "y"))
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()


def public_der(key):
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def owner_pins(approved_dir):
    """Import an independently approved reference. This function belongs
    on the collector side, never in the worker verifying a submitted subset.

    Use an authenticated baseline. For live deployment, anchor verification
    and key rotation remain mandatory upstream enrollment steps. The pinned
    VCEK/JWKS in historical replay do not refresh issuer revocation state.
    """
    folder = Path(approved_dir).absolute()
    v = obj(folder/"verifier")
    m = fixed(obj(folder/"mapping"), MAP_ORDER)
    e = obj(folder/"enrollment")
    nvml = obj(folder/"nvml")
    jwks = obj(folder/"nras/jwks.json")["keys"]
    need(v["VM"] == m["VM"] and v["UEID"] == m["UEID"])
    need(v["Session"]["Assignment"] == sha(wire(m)))
    need(v["Session"]["KeyName"] == e["KeyName"])
    need(dec(v["PCRComposite"]).hex() == e["Composite"])
    need(nvml["uuid_sha256"] == sha(m["GPU"].encode()))
    kids = {k["kid"]: sha(public_der(_pub(k))) for k in jwks}
    need(len(kids) == len(jwks) and kids[v["KeyID"]] == sha(dec(v["GPUKeyDER"])))
    return {
        "vm": {k: v[k] for k in ("VM", "Measurement", "PCRComposite", "Product")},
        "gpu": {k: v[k] for k in ("Algorithm", "UEID", "Driver", "VBIOS", "Model")},
        "t_name": e["KeyName"], "vcek_sha256": sha(dec(e["VCEK"])),
        "ak_sha256": sha(dec(e["AK"])), "gpu_uuid_sha256": nvml["uuid_sha256"],
        "gpu_cert_sha256": sha(dec(nvml["attestationCertChain"])), "signers": kids,
    }


def references(pins):
    """Default owner reference. Owner requirements must be signed separately.

    VM reference is the 32-byte quote digest for SHA-256 PCRs 0,2,4,7,
    lowercase hex, with no second hash. GPU reference is lowercase hex of
    SHA-256 over the exact UTF-8 'ueid' claim in the device JWT.
    """
    composite = dec(pins["vm"]["PCRComposite"])
    need(len(composite) == 32 and pins["gpu"]["UEID"])
    return dict(vm_pcr_sha256=composite.hex(),
                gpu_ueid_sha256=sha(pins["gpu"]["UEID"].encode("utf-8")))


def load_source(folder):
    """Collect both families from an original N10-format workspace.

    No issuance here. Store the complete source privately. Export only the
    manifest. Never pass the source directory to the subset verifier.
    """
    d = Path(folder).absolute()
    try:
        bundle = fixed(obj(d/"bundle"), "HCL VCEK OverallToken DeviceToken TPM")
        vm = dict(hcl=bundle["HCL"], vcek=bundle["VCEK"],
                  tpm=fixed(bundle["TPM"], TPM_ORDER), enrollment=obj(d/"enrollment"))
        gpu = dict(overall=bundle["OverallToken"], device=bundle["DeviceToken"],
                   nvml=obj(d/"nvml"), source=obj(d/"record"), report_digest=obj(d/"raw-hash"))
        for field in ("fixture", "response", "timing", "jwks", "captured"):
            gpu[field] = obj(d/"nras"/(field + ".json"))
        return {"vm": wire(vm, canon=True), "gpu": wire(gpu, canon=True)}
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise AcquisitionError("incomplete or unreadable source") from exc


def inventory(material):
    need(type(material) is dict and set(material) <= set(FAMILIES))
    need(all(type(data) is bytes and 0 < len(data) <= LIMIT for data in material.values()))
    return {k: {"sha256": sha(v), "bytes": len(v)} for k, v in material.items()}


def present(source, omit=None):
    """A deliberate omission is permitted only from a complete acquisition."""
    if type(source) is not dict or set(source) != set(FAMILIES):
        raise AcquisitionError("both original families required")
    if any(type(v) is not bytes or not 0 < len(v) <= LIMIT for v in source.values()):
        raise AcquisitionError("invalid original family")
    need(omit is None or omit in FAMILIES)
    selected = {k: data for k, data in source.items() if k != omit}
    return selected, dict(source=inventory(source), presented=inventory(selected), omitted=omit)


def _gpu(data, pins, session, nonce, issued):
    g = fixed(strict(data), "overall device nvml source report_digest fixture response timing jwks captured")
    v = pins["gpu"]
    summary = g["fixture"]
    response = g["response"]
    times = g["timing"]
    keys = g["jwks"]["keys"]
    sample = g["nvml"]
    source, = g["source"]
    report = dec(sample["attestationReport"])
    need(g["captured"] == [source] and source == dict(arch="HOPPER", nonce=nonce,
         evidence=sample["attestationReport"], certificate=sample["attestationCertChain"]))
    need(report[4:36].hex() == nonce and sha(report) == g["report_digest"]["report_sha256"])
    need(sample["uuid_sha256"] == sha(session["GPU"].encode()) == pins["gpu_uuid_sha256"])
    need(sha(dec(sample["attestationCertChain"])) == pins["gpu_cert_sha256"])
    need(response["result_code"] == times["exit"] == 0 and 0 <= times["received"]-times["sent"] <= 60)
    received = times["received"]
    need(issued <= received+15 and received < issued+1)
    first, rest = response["detached_eat"]
    need(first[0] == "JWT" and len(first) == 2 and set(rest) == {"GPU-0"})
    top, device = first[1], rest["GPU-0"]
    need((top, device) == (g["overall"], g["device"]))
    need(v["Algorithm"] == "ES384" and v["Model"] == "GH100")
    signer = dec(summary["DER"])
    kid = summary["KeyID"]
    need(sha(signer) == pins["signers"][kid])

    def verify(token):
        a, b, c = token.split(".")
        h = strict(b64u(a))
        need(h == dict(alg="ES384", kid=kid))
        j, = [k for k in keys if k["kid"] == kid]
        public = _pub(j)
        need(public_der(public) == signer)
        sig = b64u(c)
        need(len(sig) == 96)
        public.verify(pair(sig), (a+"."+b).encode(), ec.ECDSA(hashes.SHA384()))
        claims = strict(b64u(b))
        need(claims["eat_nonce"] == nonce and claims["iss"] == "https://nras.attestation.nvidia.com")
        need(times["sent"]-2 <= claims["iat"] <= received < claims["exp"] and claims["nbf"] <= received)
        need(0 <= issued-claims["iat"] <= 60 and claims["nbf"] <= issued < claims["exp"])
        need(claims.get("x-nvidia-attestation-warning") is None)
        return claims

    (a, b) = (verify(top), verify(device))
    need(a['x-nvidia-ver'] == b['x-nvidia-gpu-claims-version'] == '4.0')
    need(a['submods'] == {'GPU-0': ['DIGEST', ['SHA-256', sha(device.encode())]]} and a['x-nvidia-overall-att-result'] is True)
    need(b['ueid'] == v['UEID'] and v['UEID'] and (b['hwmodel'] == v['Model']) and (b['x-nvidia-gpu-driver-version'] == v['Driver']) and (b['x-nvidia-gpu-vbios-version'] == v['VBIOS']))
    need(b['dbgstat'] == 'disabled' and b['secboot'] is True and (b['measres'] == 'success'))
    need(all((b.get('x-nvidia-mismatch-' + k + '-records') is None for k in ('measurement', 'opaque-data'))))
    for name in ('attestation-report-nonce-match', 'attestation-report-signature-verified', 'attestation-report-cert-chain-fwid-match', 'attestation-report-parsed', 'arch-check', 'vbios-index-no-conflict'):
        need(b['x-nvidia-gpu-' + name] is True)
    for part in ('attestation-report', 'driver-rim', 'vbios-rim'):
        k = 'x-nvidia-gpu-' + part + '-'
        chain = b[k + 'cert-chain']
        need(chain['x-nvidia-cert-status'] == 'valid' and chain['x-nvidia-cert-ocsp-status'] == 'good' and (chain['x-nvidia-cert-ocsp-nonce-matches'] is True) and (chain['x-nvidia-cert-ocsp-response-valid'] is True))
        if part != 'attestation-report':
            need(all((b[k + flag] is True for flag in ('signature-verified', 'version-match', 'schema-validated', 'measurements-available', 'fetched'))))
    need(summary == dict(Overall=top, Device=device, KeyID=kid, DER=summary["DER"],
         Nonce=nonce, UEID=v["UEID"], Model=v["Model"], Driver=v["Driver"],
         VBIOS=v["VBIOS"], ReceivedMS=int(received*1000)))
    return sha(b["ueid"].encode("utf-8")), min(a["exp"], b["exp"]), min(a["iat"], b["iat"])


def hcl_and_ak(enrollment, bundle, v, at):
    # The archived VCEK pin is checked separately before this function.
    h = dec(bundle['HCL'])
    word = lambda i: int.from_bytes(h[i:i + 4], 'little')
    need(1236 <= len(h) <= 1 << 20 and h[:4] == b'HCLA' and ([word(i) for i in (4, 8, 12, 1216, 1220, 1224, 1232)] == [2, len(h), 2, len(h) - 1216, 1, 2, len(h) - 1236]))
    need(dec(enrollment['NV'])[:len(h)] == h and enrollment['VCEK'] == bundle['VCEK'])
    claims = h[1236:]
    report = h[32:1216]
    nonce = {1: hashlib.sha256, 2: hashlib.sha384, 3: hashlib.sha512}[word(1228)](claims).digest().ljust(64, b'\x00')
    need(report[80:144] == nonce and report[144:192] == dec(v['Measurement']) and (not int.from_bytes(report[8:16], 'little') & (1 << 18 | 1 << 19)))
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', CryptographyDeprecationWarning)
        cert = x509.load_der_x509_certificate(dec(bundle['VCEK']))
    moment = dt.datetime.fromtimestamp(at, dt.timezone.utc)
    need(cert.not_valid_before_utc <= moment <= cert.not_valid_after_utc)
    sig = utils.encode_dss_signature(*(int.from_bytes(report[s:s + 72], 'little') for s in (672, 744)))
    need(isinstance(cert.public_key().curve, ec.SECP384R1))
    cert.public_key().verify(sig, report[:672], ec.ECDSA(hashes.SHA384()))
    info = strict(claims)
    config = info['vm-configuration']
    need(config['vmUniqueId'] == v['VM'] and config['secure-boot'] is True and (config['tpm-enabled'] is True))
    (ak,) = [k for k in info['keys'] if k['kid'] == 'HCLAkPub']
    need(ak['kty'] == 'RSA' and ak['e'] == 'AQAB' and (ak['key_ops'] == ['sign']))
    public = rsa.RSAPublicNumbers(65537, int.from_bytes(b64u(ak['n']), 'big')).public_key()
    need(public.key_size in (2048, 3072, 4096) and serialization.load_der_public_key(dec(enrollment['AK'])).public_numbers() == public.public_numbers())
    return public

def tpm(enrollment, bundle, v, nonce, at):
    ak = hcl_and_ak(enrollment, bundle, v, at)
    p = bundle['TPM']
    key = v['Session']['KeyName']
    need(p == enrollment['Proof'] and key == enrollment['KeyName'])

    def verify(k, sig, tag):
        message = dec(p[k])
        ak.verify(dec(p[sig]), message, padding.PKCS1v15(), hashes.SHA256())
        need(message[:4] == bytes.fromhex('ff544347') and int.from_bytes(message[4:6], 'big') == tag)
        pos = 6

        def slab():
            nonlocal pos
            size = struct.unpack_from('>H', message, pos)[0]
            pos += 2
            start = pos
            pos += size
            need(pos <= len(message))
            return message[start:pos]
        signer = slab()
        need(signer and slab() == bytes.fromhex(nonce))
        (clock, reset, restart, safe, fw) = struct.unpack_from('>QIIBQ', message, pos)
        pos += 25
        need(safe == 1)
        if k == 'Certify':
            need(slab().hex() == key and slab())
        else:
            need(message[pos:pos + 10] == bank)
            pos += 10
            need(slab() == composite)
        need(pos == len(message))
        return ((signer, reset, restart, fw), clock)
    bank = bytes.fromhex('00000001000b03950000')
    composite = dec(v['PCRComposite'])
    need(len(composite) == 32 and enrollment['Composite'] == composite.hex())
    (signer, first) = verify('Certify', 'CertSignature', 32791)
    (witness, last) = verify('Quote', 'QuoteSignature', 32792)
    need(signer == witness and first <= last)
    area = dec(p['Public'])
    policy = hashlib.sha256(bytes(32) + bytes.fromhex('0000017f') + bank + composite).digest()
    need(len(area) == 120 and key == '000b' + sha(area) and (area[:52] == bytes.fromhex('0023000b000400320020') + policy + bytes.fromhex('00100018000b00030010')) and (area[52:54] == area[86:88] == b'\x00 '))
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b'\x04' + area[54:86] + area[88:])


def _vm(data, pins, session, nonce, issued):
    g = fixed(strict(data), "hcl vcek tpm enrollment")
    v = dict(pins["vm"], Session=session)
    need(sha(dec(g["vcek"])) == pins["vcek_sha256"])
    need(sha(dec(g["enrollment"]["AK"])) == pins["ak_sha256"])
    need(session["KeyName"] == pins["t_name"])
    bundle = dict(HCL=g["hcl"], VCEK=g["vcek"], TPM=g["tpm"])
    tpm(g["enrollment"], bundle, v, nonce, issued)
    return g["enrollment"]["Composite"]


def assess(subset, *, pins, session, issued_at, now, max_age):
    """Pure verifier for the exact submitted byte strings.

    Caller authenticates the session, pins and times. The immutable session
    includes D, P, container assignment, certified T key name and recipient.
    The challenger enforces single use of its nonce and a trusted issuance
    window. A submitted key with value None denotes an acquisition error.
    An omitted key denotes absence, never an invitation to fetch a cached
    proof. An expired or invalid item has no verified evidence digest.
    """
    need(type(subset) is dict and set(subset) <= set(FAMILIES))
    need(all(type(n) is int and n > 0 for n in (issued_at, now, max_age)))
    need(max_age <= 50)
    nonce = challenge(session)
    result = {"challenge": nonce}
    for family in FAMILIES:
        if family not in subset:
            result[family] = dict(state="absent")
            continue
        data = subset[family]
        if data is None:
            result[family] = dict(state="acquisition_error")
            continue
        if not 0 <= now-issued_at < max_age:
            result[family] = dict(state="expired" if now >= issued_at else "invalid")
            continue
        try:
            if family == "vm":
                ref = _vm(data, pins, session, nonce, issued_at)
                evidence_at = issued_at
            else:
                ref, exp, evidence_at = _gpu(data, pins, session, nonce, issued_at)
                if not now < exp or now-evidence_at >= max_age:
                    result[family] = dict(state="expired")
                    continue
            need(HEX.fullmatch(ref))
            result[family] = dict(state="valid", proof_sha256=sha(data),
                                  measurement_sha256=ref, issued=evidence_at)
        except (ValueError, KeyError, TypeError, IndexError, AttributeError,
                ArithmeticError, struct.error, InvalidSignature):
            result[family] = dict(state="invalid")
    return result


def permit_verdict(result, session):
    """Build the agent's typed component observations without issuing permission."""
    need(result["challenge"] == challenge(session))
    body = {}
    for family in FAMILIES:
        observation = result[family]
        state = observation["state"]
        out = {"State": state}
        if state == "valid":
            out.update(EvidenceSHA256=observation["proof_sha256"],
                       ReferenceSHA256=observation["measurement_sha256"],
                       Issued=observation["issued"])
        else:
            need(state in ("absent", "invalid", "expired", "acquisition_error"))
            need(observation == dict(state=state))
        body[family.upper()] = out
    body["Recipient"] = session["Recipient"]
    return body
