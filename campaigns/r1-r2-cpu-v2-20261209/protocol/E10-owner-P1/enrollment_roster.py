"""Restrict a candidate to issuer-certified NRAS keys observed by both diagnostics.

No key can be added by a workload submission. Callers must authenticate the two
independent issuer snapshots and the device enrollment before committing a plan.
"""
import base64

import attestation as att
from enrollment_review import signer
from owner import check, digest


def index(snapshot):
    entries = snapshot["keys"]
    keyed = {j["kid"]:j for j in entries}
    check(len(keyed) == len(entries) and 0 < len(keyed) <= 1024, "ambiguous issuer set")
    return keyed


def roster(first, second, at):
    """Retain the intersection, with the exact certificate, at freeze time."""
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography import x509
    a,b = index(first),index(second)
    accepted = {}
    for kid in sorted(a.keys() & b.keys()):
        check(a[kid] == b[kid], "conflicting key identifiers")
        j = a[kid]
        try:
            der = att.public_der(att._pub(j))
            active = dict(KeyID=kid,GPUKeyDER=base64.b64encode(der).decode("ascii"))
            key = signer(active,dict(keys=[j]),at)
        except (ValueError,TypeError,KeyError,IndexError,InvalidSignature,UnsupportedAlgorithm,
                x509.ExtensionNotFound):
            # Old or unusable entries cannot become an issuer for the new session.
            continue
        accepted[kid] = dict(public_key=key[kid],entry=digest(j))
    check(accepted, "empty certified issuer set")
    return accepted


def bind(pins, allowed):
    """Replace only the candidate's active key map with its prechecked roster."""
    keys = {kid:item["public_key"] for kid,item in allowed.items()}
    check(pins["signers"] and all(keys.get(k) == v for k,v in pins["signers"].items()),
          "diagnostic signer absent from the certified intersection")
    return dict(pins,signers=keys)


def component_pins(subset, pins, allowed, issued, now):
    """Use only the presented GPU bytes and an already frozen roster.

    This function cannot verify an attestation. Its result must be passed to
    the existing component verifier, which still checks the signed tokens,
    nonce, assignment, enrollment certificate, device, model and freshness.
    """
    check(issued <= now and pins["signers"] == {k:v["public_key"] for k,v in allowed.items()},
          "issuer scope drift")
    if "gpu" not in subset or subset["gpu"] is None:
        return pins
    material = att.strict(subset["gpu"])
    fixture = material["fixture"]
    kid = fixture["KeyID"]
    check(kid in allowed, "issuer outside frozen roster")
    entry = index(material["jwks"])[kid]
    check(digest(entry) == allowed[kid]["entry"], "issuer certificate changed")
    verifier = dict(KeyID=kid,GPUKeyDER=fixture["DER"])
    for stamp in {issued,now}:
        check(signer(verifier,dict(keys=[entry]),stamp) == {kid:pins["signers"][kid]},
              "invalid signer")
    return dict(pins,signers={kid:pins["signers"][kid]})
