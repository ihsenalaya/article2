"""One-time owner freeze and real CPU authorization control. No cloud API."""
import argparse
import os
import secrets
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from owner import (check, digest, wire, save, read, sha, freeze, request, authorize, HERE)
from attestation import owner_pins, references
from rehearsal import public

def pin(opa):
    return {f.name:sha(f.read_bytes()) for f in [opa, *[HERE/n for n in
        ("cases.json","workload.json","PROTOCOL.md","launch.rego","owner.py","campaign.py")]]}

def prepare(opa, root, baseline):
    root.mkdir(mode=0o700,parents=True,exist_ok=False)
    (root/"used").mkdir()
    keys = {}
    for principal in ("model-owner","reader","recorder"):
        key = Ed25519PrivateKey.generate()
        with (root/principal).open("xb") as f:
            f.write(key.private_bytes_raw())
        keys[principal] = public(key)
    approved = owner_pins(baseline)
    plan = freeze(references(approved), {keys[x]:x for x in ("model-owner","reader")})
    save(root/"plan.json",plan)
    save(root/"anchors.json",approved)
    save(root/"freeze.json",dict(study="E10-owner-P1",source="N10-Q-violation-01 initial",
        owner_sha256=digest(plan),trust_sha256=digest(approved),keys=keys,pins=pin(opa),
        expected=read(HERE/"cases.json"),frozen_ns=time.time_ns()))

def principal(root, info, name):
    key = Ed25519PrivateKey.from_private_bytes((root/name).read_bytes())
    check(public(key)==info["keys"][name],"identity drift")
    return key

def admission(opa,root,folder,case,trial,expected_freeze):
    plan = read(root/"plan.json")
    info = read(root/"freeze.json")
    check(digest(info)==expected_freeze and info["pins"]==pin(opa) and
          digest(read(root/"anchors.json"))==info["trust_sha256"],"freeze changed")
    actor = principal(root,info,"reader" if case==1 else "model-owner")
    signed = request(actor,trial,plan["workload"],int(time.time()))
    return authorize(opa,plan,info["owner_sha256"],case,trial,signed,folder,root/"used")

def cpu(opa,root,expected_freeze):
    trial = "R214-P1-01-"+secrets.token_hex(6)
    w = root/"case01"
    w.mkdir()
    info = read(root/"freeze.json")
    save(w/"reservation.json",dict(trial=trial,case=1,created_ns=time.time_ns(),freeze=expected_freeze))
    # No issuer, launcher or key service is provisioned at the reader boundary.
    decision = admission(opa,root,w,1,trial,expected_freeze)
    value = read(w/"eval.json")["result"][0]["expressions"][0]["value"]
    check(decision is None and value["allow"] is False and
          value["reason"]==info["expected"]["1"],"unexpected authorization, abort")
    facts = dict(trial=trial,case=1,bench="CPU",source="OPA CLI",freeze=expected_freeze,
                 observed=value, opa=read(w/"opa.json"), finished_ns=time.time_ns(),
                 effects=dict(authorizing_D=0,launch_requested=0,keys_released=0),
                 limit="Controller boundary, no downstream client instantiated. No GPU or kernel refusal claimed.",
                 files={p.name:sha(p.read_bytes()) for p in sorted(w.glob("*.json"))})
    sig = principal(root,info,"recorder").sign(b"RuntimeGuard/OPA-receipt/v1\0"+wire(facts))
    save(w/"receipt.json",dict(facts=facts,signature=sig.hex()))
    print(trial, value["reason"], digest(facts))

if __name__=="__main__":
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    cli.add_argument("opa",type=Path)
    cli.add_argument("store",type=Path)
    opts=cli.add_mutually_exclusive_group(required=True)
    opts.add_argument("--freeze-from",type=Path)
    opts.add_argument("--case-one")
    args=cli.parse_args()
    if args.freeze_from:
        prepare(args.opa,args.store,args.freeze_from)
        print(digest(read(args.store/"freeze.json")))
    else:
        cpu(args.opa,args.store,args.case_one)
