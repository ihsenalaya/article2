"""In-memory E9 lab issuer for the rgstartup probe fixture.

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


IMAGE = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
GENERATOR = "/var/tmp/rg-e9/bin/generator"
ANNOTATION = "ai.sovereign.io/placement-token"
FILES = ("/dev/null", "/etc/hostname", "/data/ready.json", "/data/seconds.jsonl", "/data/done.json")


def requests(version, rules):
    """Make exactly rules distinct explicit path entries, split evenly."""
    if type(version) is not int or not 1 <= version < 2**63:
        raise ValueError("invalid decision version")
    if type(rules) is not int or rules not in (10, 100, 1000):
        raise ValueError("unsupported E9 rule count")
    half = rules // 2
    # One unused exec key changes on each update without changing probe access.
    programs = [GENERATOR, f"/rg-e9/unused/version-{version:019d}"]
    programs.extend(f"/rg-e9/unused/x{i:03d}" for i in range(half - len(programs)))
    files = list(FILES)
    files.extend(f"/rg-e9/unused/f{i:03d}" for i in range(half - len(files)))
    # REXT-B uses file default allow because the gated runtime performs opens
    # during startup. This also covers plan.json, stop and atomic output files.
    return dict(exec_policy_request=dict(enforcement_mode="enforce", default_action="deny",
                                         allowed_exec_paths=sorted(programs)),
                file_policy_request=dict(default_action="allow", allowed_file_paths=sorted(files)),
                network_policy_request=dict(default_action="deny"))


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


def issue(namespace, pod, uid, node, version, rules, keypath, *, image=IMAGE, ttl=1800):
    """Return one private AIPlacementDecision. Use a globally unique Pod name.

    After creation, patch the status subresource to allow. For a later signed
    version on the same Pod, merge-patch metadata.annotations as in E3.
    """
    label = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    if not all(re.fullmatch(label, s) for s in (namespace, pod, node)):
        raise ValueError("invalid E9 namespace, Pod or worker name")
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
        raise ValueError("expected Kubernetes Pod UID")
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("expected an image pinned by digest")
    if type(ttl) is not int or ttl < 1:
        raise ValueError("TTL must be a positive number of seconds")
    now_ns = time.time_ns()
    issued = now_ns // 10**9
    payload = dict(decision_id=f"{namespace}/{pod}", decision_version=version, decision_epoch=1,
                   decision_nonce=str(now_ns), pod_uid=uid, pod_spec_hash="test-pod-spec-hash",
                   image_digest=image, model_digest="test-model-digest", node_identity=node,
                   runtime_class="rgstartup", evidence_hash="test-evidence-hash",
                   policy_hash="test-policy-hash", issued_at=issued, expires_at=issued + ttl,
                   **requests(version, rules))
    token = _sign(payload, keypath)
    return dict(apiVersion="aiops.imperium.io/v1alpha1", kind="AIPlacementDecision",
                metadata=dict(name=pod, namespace=namespace, annotations={ANNOTATION: token}),
                spec=dict(targetRef=dict(name=pod, namespace=namespace),
                          policyRef=dict(name="test-policy", namespace=namespace),
                          schedulerName="ai-attestation-scheduler"),
                status=dict(decision="allow"))
