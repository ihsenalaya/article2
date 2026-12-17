"""Verifier-side correlation. No private key, permission signing or device access."""
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from preflight import audit,require,verified_policy

def correlate(raw,authority,observed,pin,decision_key,proof,policy,now):
    # The canonical producer writes a compact JSON Body and signs those exact bytes.
    # proof is the private output of assignment.go, never a request-supplied object.
    outer=audit.load(raw)
    require(set(outer)=={"Body","Signature"} and authority!=decision_key,"incorrect envelope or pin")
    x=outer["Body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority)).verify(
        bytes.fromhex(outer["Signature"]),b"RuntimeGuard/GPU/assignment/v1\0"+audit.wire(x))
    require(type(x["Issued"]) is int and type(x["Expires"]) is int and
            0<x["Issued"]<=now<x["Expires"]<=x["Issued"]+15,"expired assignment")
    require(audit.wire(x["Leaf"],True)==audit.wire(pin["leaf"],True),"unrelated leaf")
    require(all(x[k]==proof[k] for k in ("Binding","Challenge","Evidence","Session","KeyName")) and
            x["Leaf"]["AssignmentSHA256"]==proof["Assignment"],"unrelated platform evidence")
    require(all(x[k]==observed[v] for k,v in (("PID","pid"),("Boot","boot"),("Container","container_id"),
            ("Name","container_name"),("Session","session"))) and x["Leaf"]["Cgroup"]==observed["leaf"],
            "OCI process mismatch")
    trace=verified_policy(policy,pin,decision_key,now)
    require(trace["decisionHash"]==x["Decision"] and trace["policyHash"]==x["Policy"],"unrelated policy")
    return dict(uid=x["Leaf"]["UID"],generation=x["Leaf"]["Generation"],tpm_binding=x["Binding"],
                decision=x["Decision"],policy=x["Policy"],evidence=x["Evidence"],assignment=proof["Assignment"],
                model=x["Leaf"]["ModelDigest"],image=x["Leaf"]["ImageDigest"].split("@sha256:")[1],
                permit_sha256=hashlib.sha256(raw).hexdigest())
