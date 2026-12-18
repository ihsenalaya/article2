"""Read-only, historical A11 compatibility replay. No enrollment or live grant.

Requires private Pod archives and the pinned Linux native verifier. No guest
commands are executed. The A11 recipient was Ed25519; it cannot unwrap an
E10 key. We verify its original context without replacing it by a test key.
"""
import argparse
import ast
import json
import re
import socket
import struct
from pathlib import Path
from types import SimpleNamespace
import live_gate as g
from live_gate import _read as read, check, sha, c2
import review9

BASE = g.C2.parent
ADMIT = "46901b363b45d23f8b6643d49f0316f17856776caa3d4003e9c1f88fbb8dd50b"


def selected(path, names, **scope):
    tree = ast.parse(path.read_bytes(), str(path))
    tree.body = [f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name in names]
    check({f.name for f in tree.body} == set(names), "function inventory")
    exec(compile(tree, str(path), "exec"), scope)
    return SimpleNamespace(**scope)


def matcher(source):
    check(sha(source.read_bytes()) == ADMIT, "unexpected A11 controller")
    h0 = SimpleNamespace(IMAGE="vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484")
    audit = SimpleNamespace(PROFILE="runtime-guard-policy-derivation/nvidia-v1")
    gate = selected(BASE/"H100-R5-20261217/preflight.py", ["policy"], h0=h0, audit=audit,
                    require=check, re=re)
    fnv = selected(BASE/"H100-launch-20261218-A5/profile.py", ["fnv"])
    decoder = selected(BASE/"H100-activation-20261218-A3/device_control.py", ["decode"])
    compat = selected(source, ["match", "match_maps", "word"], require=check,
                      au=SimpleNamespace(gate=gate), policy=fnv, decode=decoder.decode,
                      tls5=SimpleNamespace(wire=c2.canon), socket=socket, struct=struct, sha=sha)
    return compat.match, gate.policy


def wire(value):
    return json.dumps(value, separators=(",", ":")).encode()


def enrollment(w):
    expect = read(w/"expected")
    v, m = expect["Verifier"], expect["Mapping"]
    ctx, receipt = v["Session"], read(w/"external")
    check(v == read(w/"verifier") and ctx["Assignment"] == receipt["Assignment"] == sha(wire(m))
          and ctx["ID"] == receipt["Session"] and ctx["KeyName"] == receipt["KeyName"]
          and receipt["Challenge"] == sha(wire(dict(Domain="RuntimeGuard/session/v1",Session=ctx))),
          "archived context")
    profile = read(w/"tpm")
    check(profile["Binding"] == receipt["Binding"] and profile["Composite"] == c2.raw(v["PCRComposite"]).hex(),
          "certified binding")
    for k in ("KeyName","UID","Node","Cgroup","Decision","Policy","Generation"):
        check(profile[k] == ctx[k], "archived pin "+k)
    return v, receipt, g._point(read(w/"bundle"), ctx["KeyName"]), expect["Issued"]


def replay(root, exe, source):
    check(__debug__ and sha(exe.read_bytes()) == c2.PIN, "wrong executable or optimization")
    match, policy = matcher(source)
    journal = review9.audit_run(root, exe)
    check(journal == read(root/"review-all.json"), "native replay drift")
    out = []
    boot_labels, uids, challenges = set(), set(), set()
    for trial in journal:
        w = root/trial["trial"]
        v, auth, point, when = enrollment(w)
        ctx = v["Session"]
        boot_labels.add(ctx["ID"])
        uids.add(ctx["UID"])
        challenges.add(auth["Challenge"])
        seen = {ctx["Nonce"]}
        gaps = []
        for sub in sorted(w.glob("reattest-*")):
            new, refreshed, new_point, issued = enrollment(sub)
            g._validate_refresh(v,new,point,new_point,when,issued,seen)
            check(refreshed["Challenge"] not in challenges, "duplicate challenge")
            challenges.add(refreshed["Challenge"])
            seen.add(new["Session"]["Nonce"])
            gaps.append(issued-when)
            when = issued
        p = read(w/"active")
        o = read(w/"observation")
        devices = p["spec"]["deviceAccess"]["allowedDevicePaths"]
        policy(p, ctx["Node"], ctx["UID"], int(ctx["Cgroup"]), devices)
        for f in sorted((w/"archive"/ctx["UID"]).glob("*.published.json")):
            c2.validate_identity(read(f),ctx,auth["Binding"])
        pins = prev = epoch = None
        seq = count = conforming = 0
        maps = set()
        for f in sorted(w.glob("sample-*")):
            x = read(f)
            if x["ob"]["Phase"] != "running":
                continue
            if pins is None:
                agent, = x["agent"]
                container, = agent["status"]["containerStatuses"]
                pins = dict(pod=agent["metadata"]["uid"],container=container["containerID"],boot=o["Boot"])
            maps.add(match(x,o,pins,p))
            status = x["chain"]["tip"]["status"]
            n = status["evidenceSequence"]
            item = trial["reports"][n-1]
            report = dict(count=n, uid=ctx["UID"], epoch=status["monitorEpoch"],
                          binding_hash=auth["Binding"], generation=ctx["Generation"], leaf=int(ctx["Cgroup"]),
                          digest=status["signature"]["payloadDigest"], valid=item["valid"],
                          authorized_and_compliant=item["compliant"],
                          decision_hash=ctx["Decision"],policy_hash=ctx["Policy"])
            seq, prev = g.verify_observation(x["chain"],ctx,auth["Binding"],w/"archive",
                                            report,seq_before=seq,prior=prev,epoch=epoch)
            epoch = report["epoch"]
            check(sha(prev) == item["sha256"], "replayed T digest")
            count += 1
            if item["valid"] and item["compliant"] and item["verification"]["signature_verified"]:
                conforming += 1
        check(len(maps) <= 1, "map changes")
        out.append(dict(kind=w.name.split("-")[0], device_paths=len(devices), refresh_gaps=gaps,
                        reports=len(trial["reports"]), verified=sum(r["valid"] for r in trial["reports"]),
                        compliant=sum(r["compliant"] for r in trial["reports"]),
                        measured_samples=count, positive_sample_tips=conforming))
    check(len(boot_labels)==1 and len(uids)==len(journal), "A11 boot or UID coverage")
    return dict(archive="A11", historical_only=True, live_grants=0, unique_uids=len(uids),
                boot_labels=len(boot_labels), distinct_challenges=len(challenges), rows=out)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=Path)
    p.add_argument("verifier", type=Path)
    p.add_argument("controller", type=Path)
    args = p.parse_args()
    print(json.dumps(replay(args.archive,args.verifier,args.controller), sort_keys=True))
