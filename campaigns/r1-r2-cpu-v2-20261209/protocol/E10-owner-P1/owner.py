"""R2.14 controller boundary. No Kubernetes input can select the owner's policy."""
from pathlib import Path
import base64
import hashlib
import json
import os
import secrets
import subprocess
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
REGO = HERE / "launch.rego"
CONTEXT = b"RuntimeGuard/owner-request/v1\0"

def check(value, message):
    if not value:
        raise ValueError(message)

def wire(obj, ordered=False):
    return json.dumps(obj, sort_keys=not ordered, ensure_ascii=True,
                      allow_nan=False, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(obj):
    return sha(wire(obj))

def unique(pairs):
    out = dict(pairs)
    check(len(out) == len(pairs), "duplicate field")
    return out

def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)

def read(path):
    return decode(Path(path).read_bytes())

def save(path, obj):
    with open(path, "xb") as f:
        f.write(wire(obj, True))
        f.flush()
        os.fsync(f.fileno())

def run(argv, input_data=None):
    reply = subprocess.run(argv, input=input_data, capture_output=True, timeout=12, check=True)
    return decode(reply.stdout)

def requirements(case, refs):
    check(type(case) is int and 1 <= case <= 7, "unknown case")
    base = dict(profile="control" if case == 2 else "enriched",
                require_vm=True, require_gpu=True, max_age_seconds=50)
    if case != 2:
        for i, k in enumerate(("vm_pcr_sha256", "gpu_ueid_sha256"), 4):
            value = refs[k]
            check(len(value) == 64 and bytes.fromhex(value).hex() == value, "reference")
            base[k] = sha(("R2.14/alternative/v1/" + k + "/" + value).encode()) if case == i else value
    return base

def freeze(refs, principals):
    # The owner and test conductor supply this file before any launch; the Pod has no write access.
    check(set(principals.values()) == {"model-owner", "reader"} and len(principals) == 2, "principal set")
    return dict(schema="owner-1", rego=sha(REGO.read_bytes()), principals=principals,
                workload=read(HERE / "workload.json"),
                cases={str(i): requirements(i, refs) for i in range(1, 8)})

def request(key, trial, workload, now):
    body = dict(request_id="r-" + secrets.token_hex(16), trial=trial,
                issued=now, request=decode(wire(workload)))
    return dict(body=body, key=key.public_key().public_bytes_raw().hex(),
                signature=key.sign(CONTEXT + wire(body)).hex())

def authorize(opa, plan, frozen_hash, case, trial, signed, folder, seen):
    check(digest(plan) == frozen_hash and plan["rego"] == sha(REGO.read_bytes()), "plan drift")
    auth_key = signed["key"]
    principal = plan["principals"][auth_key]
    check(principal == ("reader" if case == 1 else "model-owner"), "unexpected identity")
    body = signed["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(auth_key)).verify(
        bytes.fromhex(signed["signature"]), CONTEXT + wire(body))
    check(body["trial"] == trial and 0 <= time.time() - body["issued"] <= 15, "request context")
    rid = body["request_id"]
    check(len(rid) == 34 and rid.startswith("r-") and bytes.fromhex(rid[2:]).hex() == rid[2:], "request id")
    save(seen / rid, {"trial": trial})
    owner = dict(subject="model-owner", workload=plan["workload"], constraints=plan["cases"][str(case)])
    revision = digest(dict(rego=plan["rego"], data=owner))
    owner["revision"] = revision
    inp = dict(**body, authenticated=True, subject=principal, revision=revision)
    save(folder / "request.json", signed)
    save(folder / "data.json", {"owner": owner})
    save(folder / "input.json", inp)
    cmd = [opa, "eval", "--format=json", "--strict-builtin-errors", "--fail", "--stdin-input",
           "--data", REGO, "--data", folder / "data.json", "data.runtimeguard.launch.decision"]
    result = run(cmd, wire(inp))
    save(folder / "eval.json", result)
    row, = result["result"]
    expr, = row["expressions"]
    value = expr["value"]
    check(type(value["allow"]) is bool and value["decision_id"] == rid and
          value["policy_revision"] == revision, "unbound response")
    if value["allow"]:
        check(set(value) == {"allow", "requirements", "decision_id", "policy_revision"} and
              wire(value["requirements"]) == wire(owner["constraints"]) and
              principal == owner["subject"] and wire(body["request"]) == wire(owner["workload"]),
              "unexpected policy grant")
    else:
        check(value.get("reason") == "RequestNotAuthorized" and "requirements" not in value, "undefined refusal")
    summary = dict(allow=value["allow"], decision_id=rid, rego_revision=revision, rego_sha256=plan["rego"],
                   input_sha256=digest(inp), response_sha256=digest(value))
    save(folder / "opa.json", summary)
    if not value["allow"]:
        return None
    r = value["requirements"]
    owner_d = dict(profile=r["profile"], opa_decision_id=rid, rego_revision=revision,
                   opa_input_sha256=digest(inp), opa_response_sha256=digest(value))
    owner_d.update({k: r[k] for k in ("require_vm", "require_gpu", "max_age_seconds",
                                      "vm_pcr_sha256", "gpu_ueid_sha256") if k in r})
    return owner_d

def issue(folder, tools, transit, pub, payload, plan, agent, namespace, pod, owner_d):
    check(owner_d is not None and payload["decision_id"] == "d-" + pod, "grant required")
    opa = read(folder / "opa.json")
    check(opa["allow"] is True and owner_d["opa_decision_id"] == opa["decision_id"]
          and owner_d["opa_input_sha256"] == digest(read(folder / "input.json"))
          and owner_d["opa_response_sha256"] == digest(dict(decision_id=opa["decision_id"],
          allow=True, policy_revision=owner_d["rego_revision"],
          requirements={k:v for k,v in owner_d.items() if not k.startswith(("opa_", "rego_"))})), "grant mismatch")
    w = plan["workload"]
    rights = {k:v for k,v in payload.items() if k.endswith("_request")}
    normalized = decode(wire(rights))
    check(normalized["gpu_access_request"].pop("assignment_sha256") == payload["evidence_hash"]
          and normalized == w["rights"] and payload["model_digest"] == w["model_digest"]
          and payload["image_digest"] == w["image"] and payload["runtime_class"] == "nvidia", "workload changed")
    payload = dict(payload, owner_requirements=owner_d)
    payload["policy_hash"] = digest(dict(**rights, owner_requirements=owner_d))
    path = folder / "payload.json"
    save(path, payload)
    cmd = [tools / "gpu-decision", "-payload", path, "-key-version", "1", "-require-owner"]
    signing = run(cmd + ["-action", "input"])
    response = transit("POST", "transit/sign/decision", signing)
    sig = folder / "bao.signature"
    save(sig, {"data": {"signature": response["data"]["signature"]}})
    token = run(cmd + ["-action", "assemble", "-signature-file", sig, "-public-key-hex", pub])
    save(folder / "token.json", token)
    spec = run([tools / "owner-policy", "-decision", folder / "token.json", "-public-key-hex", pub,
                "-agent-image", agent, "-namespace", namespace, "-pod", pod])
    save(folder / "derived.json", spec)
    check(spec["binding"]["gpuAssignmentHash"] == spec["derivation"]["evidenceHash"]
          == payload["evidence_hash"], "assignment meaning changed")
    return token, spec
