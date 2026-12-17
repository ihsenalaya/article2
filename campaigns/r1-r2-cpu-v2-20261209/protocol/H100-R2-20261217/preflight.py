"""H100 R2. Validate a signed external preflight receipt before loading the E10 engine.

This is a consumer of verified observations. It does not collect host evidence,
replace vendor attestation, authorize infrastructure, or release a key.
"""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
LAB = HERE.parent / "HCPU-R1-20261217"
sys.path.insert(0, str(LAB))
import h0
import model_adapter

MODEL = json.loads((LAB / "inputs.json").read_bytes())["model"]["revision"]
MANIFEST = hashlib.sha256((LAB / "inputs.json").read_bytes()).hexdigest()


def require(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def policy(raw, host, uid, leaf, rights):
    """Check native CR fields independently of the signed verdict summary."""
    spec, state = raw["spec"], raw["status"]
    generation = raw["metadata"]["generation"]
    require(type(generation) is int and generation > 0, "generation")
    require(spec["enforcementMode"] == "enforce", "audit or unspecified mode")
    require(spec["binding"]["podUID"] == uid and
            spec["binding"]["nodeIdentity"] == host == state["appliedNodeName"], "binding")
    require(state["appliedPolicyGeneration"] == generation and
            state["evidenceMode"] == "real" and state["decision"] == "active" and
            state["verificationStatus"] == "Verified", "inactive or simulated policy")
    ready = [c for c in state["conditions"] if c["type"] == "EnforcementReady"]
    require(len(ready) == 1 and ready[0]["status"] == "True" and
            ready[0]["observedGeneration"] == generation, "EnforcementReady")
    require(type(leaf) is int and leaf > 0 and str(leaf) in state["appliedCgroupIDs"], "wrong leaf")
    device = spec["deviceAccess"]
    files = spec["fileAccess"]
    require(device["defaultAction"] == "deny" and not device.get("allowedDevicePaths"), "device defaults")
    paths = {p for p in files.get("allowedPathPrefixes", []) if p.startswith("/dev/nvidia")}
    require(paths == set(rights) and not paths.intersection(files.get("deniedPathPrefixes", [])),
            "NVIDIA rule mismatch")
    return generation


def probe(pair, context):
    allow, deny = pair["allow"], pair["deny"]
    require(allow["attempt"] and deny["attempt"] and allow["attempt"] != deny["attempt"], "probe identity")
    require(isinstance(allow["visible"], list) and allow["visible"] == deny["visible"] and "/dev/nvidia0" in allow["visible"], "device visibility")
    require(set(allow["paths"]) == set(deny["paths"]) | {"/dev/nvidia0"} and
            "/dev/nvidia0" not in deny["paths"], "permission contrast")
    for record in (allow, deny):
        generation = policy(record["policy"], context["node"], record["uid"], record["leaf"], record["paths"])
        event = record["hook"]
        require(record["boot"] == context["boot"] and record["gpu"] == context["gpu"] and
                record["image"] == context["image"] and record["trusted_derive"] is True, "cold or unrelated probe")
        require(event["name"] == "lsm/file_open" and event["path"] == "/dev/nvidia0" and
                event["generation"] == generation and event["leaf"] == record["leaf"] and
                event["attempt"] == record["attempt"] and event["pid"] == record["pid"] and
                event["tid"] == record["tid"] and event["prior_ret"] == 0, "unattributed device open")
        require(all(type(record[k]) is int for k in ("errno","pid","tid","map_enforcement",
                "lost","deny_override","benchmark_mode")) and min(record["pid"],record["tid"]) > 0, "missing syscall data")
        require(record["lost"] == 0 and record["map_enforcement"] == 1 and
                record["deny_override"] == 0 and record["benchmark_mode"] == 0, "inactive or override")
    require(allow["opened"] is True and allow["hook"]["verdict"] == "allow" and allow["errno"] == 0 and
            allow["inference_engine"] == "vllm" and allow["inference_ok"] is True, "positive control")
    require(deny["hook"]["verdict"] == "deny" and deny["errno"] == 1 and
            deny["opened"] is False, "no demonstrated EPERM")


def validate(receipt, public_hex, expected, now):
    # The independent verifier authenticates the raw observations and signs
    # their normalized representation. Never take its public key from the receipt.
    body = receipt["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
        bytes.fromhex(receipt["signature"]), canonical(body))
    require(body["schema"] == "rg-h100-enforce-v2" and body["context"] == expected, "wrong session")
    require(all(expected.get(k) for k in ("nonce", "session", "node", "boot", "gpu", "image",
                                           "vllm", "uid", "leaf", "generation")), "missing pins")
    require(re.fullmatch(r".+@sha256:[0-9a-f]{64}", expected["image"]), "floating image")
    require(0 <= now - body["issued"] <= 15 and now < body["deadline"] == expected["deadline"], "stale or closed session")
    require(body["engine"] == "vllm" and body["revision"] == MODEL and
            body["manifest_sha256"] == MANIFEST, "wrong inference stack")
    require("bpf" in body["active_lsms"] and isinstance(body["active_lsms"], list) and
            {"lsm/file_open", "lsm/socket_connect"} <= set(body["attached"]), "inactive BPF-LSM")
    require(all(body[k] is True for k in ("valid", "authorized_and_compliant", "hardware_binding",
            "cc_on", "trusted_derive", "shutdown_protection", "no_trace_loss")), "missing mandatory evidence")
    require(all(type(body[k]) is int for k in ("map_enforcement","deny_override","benchmark_mode")), "map data")
    require(body["map_enforcement"] == 1 and body["deny_override"] == body["benchmark_mode"] == 0,
            "wrong effective mode")
    reference, candidate = body["h0_reference"], body["h0_vllm"]
    h0.compare(reference, candidate)
    require(candidate["versions"]["vllm"] == expected["vllm"] and
            candidate["token_ids"] == [[32], [33], [34]], "H0 version or tokenizer mismatch")
    require("/dev/nvidia0" in body["paths"], "missing target")
    require(policy(body["policy"], expected["node"], expected["uid"], expected["leaf"], body["paths"])
            == expected["generation"], "unexpected generation")
    probe(body["device_test"], expected)
    return {"preflight_consistent": True, "engine": "vllm", "mode": "enforce",
            "allocation_authorized": False, "key_release": False}


def load_engine(path, receipt, public_hex, expected):
    """New E10 inference entry. Use only after independent authorization."""
    require(os.environ.get("RG_AUTHORIZED_PHASE") == "E10", "E10 disabled")
    validate(receipt, public_hex, expected, time.time())
    require(importlib.metadata.version("vllm") == expected["vllm"], "vLLM package drift")
    return model_adapter.Engine(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Offline verification only")
    cli.add_argument("receipt", type=Path)
    cli.add_argument("pinned_public_hex", type=Path)
    cli.add_argument("expected_context", type=Path)
    args = cli.parse_args()
    print(json.dumps(validate(json.loads(args.receipt.read_bytes()), args.pinned_public_hex.read_text().strip(),
                              json.loads(args.expected_context.read_bytes()), time.time())))
