"""In-memory F4 issuer following scale-generator on the dedicated CPU bench.

The order of signed fields follows operator/pkg/token/token.go. As in the
E3 and REXT fixtures, the model, Pod spec, evidence and policy hash fields
are synthetic test metadata. This code performs no API calls.
"""
import json
import os
import re
import stat
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


IMAGE = "ghcr.io/ihsenalaya/runtimeguard-qcpu-perf-workload@sha256:d71e3971b49bb71c363172219173e52fdf46bd74a44d519aa58d6731ff704203"
ANNOTATION = "ai.sovereign.io/placement-token"

def _sign(payload, keypath):
    with Path(keypath).open("rb") as stream:
        mode = os.fstat(stream.fileno()).st_mode
        if not stat.S_ISREG(mode) or (os.name == "posix" and mode & 0o077):
            raise PermissionError("expected private scheduler key file")
        try:
            data = json.load(stream)
            private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["PRIVATE_KEY_HEX"]))
            public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data["PUBLIC_KEY_HEX"]))
        except (ValueError, KeyError, TypeError):
            raise ValueError("invalid scheduler key record") from None
    body = json.dumps(payload, separators=(",", ":")).encode("ascii")
    signature = private.sign(body)
    public.verify(signature, body)
    return json.dumps(dict(payload=payload, signature=signature.hex()), separators=(",", ":"))


def issue(namespace, pod, uid, node, keypath, *, image=IMAGE, ttl=1800):
    """Return one private AIPlacementDecision. Use a globally unique Pod name.

    After creation, patch the status subresource to allow. Use one decision per UID.
    """
    label = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    if not all(re.fullmatch(label, s) for s in (namespace, pod, node)):
        raise ValueError("invalid F4 namespace, Pod or worker name")
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
        raise ValueError("expected Kubernetes Pod UID")
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("expected an image pinned by digest")
    if type(ttl) is not int or ttl < 1:
        raise ValueError("TTL must be a positive number of seconds")
    now_ns = time.time_ns()
    issued = now_ns // 10**9
    payload = dict(decision_id=f"{namespace}/{pod}", decision_version=1, decision_epoch=1,
                   decision_nonce=str(now_ns), pod_uid=uid, pod_spec_hash="scale-test-pod-spec-hash",
                   image_digest="scale-test-image-digest", model_digest="scale-test-model-digest", node_identity=node,
                   runtime_class="kata-qemu-snp", evidence_hash="scale-test-evidence-hash",
                   policy_hash="scale-test-policy-hash", issued_at=issued, expires_at=issued + ttl)
    token = _sign(payload, keypath)
    return dict(apiVersion="aiops.imperium.io/v1alpha1", kind="AIPlacementDecision",
                metadata=dict(name=pod, namespace=namespace, labels={"perf-run":namespace,"experiment":"f4"}, annotations={ANNOTATION: token}),
                spec=dict(targetRef=dict(name=pod, namespace=namespace),
                          policyRef=dict(name="test-policy", namespace=namespace),
                          schedulerName="ai-attestation-scheduler"),
                status=dict(decision="allow"))
