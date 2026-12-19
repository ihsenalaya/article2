"""CPU-only P7 regression against a supplied, unpacked controller.

Use the P4 guest-identity (only python, tools and devices are read into the
simulation). Normal mode checks six admissions using the root policy module,
real OPA CLI and a disposable, Unix-only OpenBao. D stays at generation 1.
Set --generation to the P generation, independent of the D generation. --expect-p4-rejection is
the historical negative control. No lease, controller entry point, cluster,
permanent keys, hardware or formal trial records are used. Synthetic Pod,
measurement, API and continuity inputs are discarded after the replay.
"""
import argparse
import ast
from contextlib import nullcontext
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from types import ModuleType
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import owner_stack

HERE = Path(__file__).resolve().parent
PROFILE = "617660781a8c34b9a7b7a69b2ff9f544ae2b18b4714f490a6ad187260c42f914"
STALE = "11e6a328e21964c407e78b1701f0dde6f07d09851e388d160dfc1c236c5c2d82"
GUIDE = "f61e7a95caccc0af3c7e4c5cf396e73b70474bd4039eab30d59e2a9479c736c7"
STACK = "1e7472c9f64aba0a7ca78865c6918c18174bc79769e41b337e1c1580621978c0"
CONTINUITY = "50d595c00da1cb7d08cab18256c916624197b147b4d190d2535970ddb96f23ac"
GUARD = "0cc5aad3951050cf19415f2b0957611f0647036ea0eff8d2f005f52b7ed8554a"
P4_MISSING = {"/.rg-h0-tree-v1/proc/62", "/.rg-h0-tree-v1/proc/63", "/proc/62", "/proc/63"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def content(base, name):
    path = base / name
    require(path.is_file() and path.resolve() == path, "missing or redirected " + str(name))
    return path.read_bytes()


def load(name, path, raw):
    # Compile the exact checked source. No sys.path overlay or stale bytecode.
    require(name not in sys.modules, "already imported " + name)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    require(Path(module.__file__).resolve() == path, "wrong origin " + name)
    return module


def load_bundle(base, historical):
    # Inspect the dispatch without importing the live controller.
    tree = ast.parse(content(base, "admit6.py"))
    imports = {x.asname: x.name for node in tree.body if isinstance(node, ast.Import)
               for x in node.names}
    require((imports.get("policy"), imports.get("g"), imports.get("ext")) ==
            ("h0profile", "guard6", "p1_adapter") and any(
                isinstance(x, ast.Call) and ast.unparse(x.func) == "ext.decision"
                for x in ast.walk(tree)), "admission dispatch changed")
    root = content(base, "h0profile.py")
    asset = content(base, "assets/h0profile.py")
    require(sha(root) == (STALE if historical else PROFILE), "wrong controller h0profile.py")
    require(not historical or asset == root, "P4 overwrite not reproduced")
    guard = content(base, "guard6.py")
    require(sha(guard) == GUARD, "wrong guard6")
    files = ("owner", "transit", "attestation", "attestation_live", "rehearsal",
             "campaign", "owner_audit", "observer.verify", "attempt", "p1_adapter")
    sources = {key: key.replace(".", "/") + ".py" for key in files}
    checked = {}
    for name in (*sources.values(), "launch.rego", "workload.json", "PROTOCOL.md", "cases.json"):
        checked[name] = content(base, name)
        source = "p1_adapter_p7.py" if name == "p1_adapter.py" and not historical else name
        require(checked[name] == content(HERE, source), "different controller file " + name)
    verified = base / "verified"
    rows = {Path(folder) / f: content(verified, Path(folder) / f)
            for folder, names in owner_stack.FILES.items() for f in names}
    require(owner_stack.manifest(rows) == STACK == content(base, "stack-pin").decode().strip()
            and sha(rows[Path("H100-R5-20261217/continuity.py")]) == CONTINUITY,
            "different verified stack")
    profile = load("h0profile", base / "h0profile.py", root)
    g = load("guard6", base / "guard6.py", guard)
    g.verify_stack(verified, STACK)
    observer = ModuleType("observer")
    observer.__path__ = [str(base / "observer")]
    require("observer" not in sys.modules, "observer imported before replay")
    sys.modules["observer"] = observer
    for name, file in sources.items():
        load(name, base / file, checked[file])
    for rel, raw in rows.items():
        if rel.suffix == ".py":
            load(rel.stem, verified / rel, raw)
    import adapter_p7_test
    import preflight
    require(preflight.manifest() == STACK and
            Path(adapter_p7_test.p1_adapter.__file__) == base / "p1_adapter.py"
            and adapter_p7_test.p1_adapter.attempt is adapter_p7_test.attempt,
            "controller binding")
    return profile, g, dict(controller=sha(root), guest_asset=sha(asset), guard=sha(guard),
                            adapter=sha(checked["p1_adapter.py"]), stack=STACK)


def fixture(work, case, workload, guard):
    from owner import digest, save
    folder = work / f"synthetic-{case}"
    folder.mkdir()
    pod = "rg-h0-vllm-" + secrets.token_hex(4)
    uid, node = str(uuid.uuid4()), "cpu-development"
    image = workload["image"]
    container = dict(name="vllm", image=image, resources=dict(limits={"nvidia.com/gpu": "1"}),
                     command=["/usr/bin/python3.12", "-I", "-B", "/opt/rg-dispatch.py"],
                     args=["E10", "/models/Qwen2.5-7B-Instruct"],
                     env=[dict(name=k, value=v) for k, v in
                          {**guard.RUNTIME, **guard.env(STACK)}.items()])
    spec = dict(nodeName=node, runtimeClassName="nvidia", containers=[container])
    guard.pod_check(spec, STACK)
    save(folder / "mapping", dict(VM="simulated", UEID="simulated",
         GPU="GPU-11111111-2222-3333-4444-555555555555", Node=node, UID=uid,
         Boot=str(uuid.uuid4()), Container=secrets.token_hex(32), Cgroup=str(10000+case),
         Name="vllm", PodSpecHash=digest(spec), Image=image.split("@sha256:")[1],
         Model=workload["model_digest"], RuntimeClass="nvidia", PID=20000+case))
    save(folder / "pod-record", dict(pod=pod, uid=uid, node=node))
    save(folder / "held-pod", dict(metadata=dict(uid=uid, name=pod), spec=spec))
    return folder


def run(work, base, guide_path, private, historical, generation):
    require(type(generation) is int and 0 < generation < 2**63, "P generation must be a positive int64")
    profile, guard, fingerprints = load_bundle(base, historical)
    import adapter_p7_test as cpu
    import campaign
    import continuity
    from owner import decode, digest, freeze, read, save, wire
    import p1_adapter
    import preflight
    from rehearsal import public, SIM
    from transit import transit

    fields = read(guide_path)
    guide = {name: fields[name] for name in ("python", "tools", "devices")}
    require(digest(guide) == GUIDE, "expected projected P4 guest identity")
    local, root, tools = work / "local", work / "formal-p1", work / "bin"
    for path in (local, root, root / "used", tools):
        path.mkdir()
    for name in ("gpu-decision", "owner-policy", "agent-owner-check"):
        (tools / name).symlink_to(private / "bin" / name)
    (work / "opa").symlink_to(private / "opa")
    keys = {}
    for name in ("model-owner", "reader"):
        key = Ed25519PrivateKey.generate()
        cpu.write(root / name, key.private_bytes_raw())
        keys[name] = public(key)
    plan = freeze(SIM, {value: name for name, value in keys.items()})
    info = dict(study="synthetic", keys=keys, owner_sha256=digest(plan),
                pins=campaign.pin(work / "opa"))
    token = digest(info)
    require(token != p1_adapter.FROZEN, "development only")
    save(root / "plan.json", plan)
    save(root / "freeze.json", info)
    save(local / "guest-identity", guide)
    image = {"agent": {"image": decode(content(base, "images.json"))["agent"]["image"]}}
    for name in ("images.json", "controllers-owner.json"):
        save(local / name, image)
    save(local / "bao-connection", dict(socket="disposable", token="unused"))
    rules = profile.signed(guide["python"], guide["devices"], guide["tools"])
    guard.rule_check(rules)
    rules["gpu_access_request"] = dict(allowed_device_paths=guide["devices"])
    rights = decode(wire(rules))
    expected = decode(wire(plan["workload"]["rights"]))
    files = expected["file_policy_request"]["allowed_file_paths"]
    require(len(files) == 201 and P4_MISSING <= set(files), "reference file rules")
    if historical:
        files[:] = [f for f in files if f not in P4_MISSING]
    require(rights == expected, "non-P4 divergence in workload rights")

    rows, requests, signed = [], set(), []
    service = (nullcontext((None, public(Ed25519PrivateKey.generate()))) if historical
               else transit(private / "bao"))
    with service as (api, key), patch.dict(os.environ, RG_P1_PRIVATE=str(work)), \
            patch.object(p1_adapter, "FROZEN", token):
        cpu.write(local / "decision.pub", key.encode())

        def sign(*args):
            require(not historical, "P4 attempted to issue D")
            signed.append(case)
            return api(*args)

        for case in range(2, 8):
            sample = fixture(work, case, plan["workload"], guard)
            w = work / str(case)
            try:
                row = cpu.exercise(work, generation, case, sample, key, sign, SIM, preflight, profile, guard)
            except ValueError as exc:
                if not historical or str(exc) != "workload changed":
                    raise
                require(not any((w / f).exists() for f in ("owner/payload.json", "owner/token.json",
                    "owner/bao.signature", "token", "decision", "api-token.json", "policy")),
                    "unexpected issuance")
                row = dict(case=case, observed="workload changed", stage="before D")
            else:
                require(not historical, "P4 did not reject")
                row.pop("opa_id")
            result = read(w / "owner/opa.json")
            require(result["allow"] is True, "unexpected OPA outcome")
            requests.add(result["decision_id"])
            rows.append(row)
    require(len(requests) == len(list((root / "used").iterdir())) == 6 and
            signed == ([] if historical else list(range(2, 8))), "request or signing count")
    if not historical:
        cpu.replay(preflight, continuity, work)
    return dict(cpu_development=True, formal_attempts=0, hardware=False, api_simulated=True,
                observations_simulated=True, oci_deployed=False, live_OPA=len(requests),
                live_Transit=len(signed), continuity_replayed=0 if historical else 2,
                historical_control=historical, guide_sha256=GUIDE, bundle_sha256=fingerprints,
                file_grants=len(files), reasons=rows,
                D_generation=None if historical else 1, P_generation=None if historical else generation,
                pin_checks=sum(r.get("pin_checks", 0) for r in rows),
                stale_checks=sum(r.get("stale_checks", 0) for r in rows))


if __name__ == "__main__":
    os.umask(0o077)
    sys.dont_write_bytecode = True
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--controller", type=Path, required=True, help="unpacked controller/ directory")
    cli.add_argument("--guide", type=Path, required=True, help="P4 guest-identity JSON")
    cli.add_argument("--tools", type=Path, required=True, help="opa, bao and bin/ with Go CLIs")
    cli.add_argument("--expect-p4-rejection", action="store_true", help="historical negative control")
    cli.add_argument("--generation", type=int, default=2, help="simulated P generation (default 2)")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="p1-bundle-") as directory:
        summary = run(Path(directory), args.controller.resolve(), args.guide,
                      args.tools.resolve(), args.expect_p4_rejection, args.generation)
    print(json.dumps(summary, sort_keys=True))
