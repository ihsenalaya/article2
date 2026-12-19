"""Replay issuer selection independently of the formal application verdicts."""
import argparse
import copy
from pathlib import Path

import attestation as att
import attestation_replay as history
from enrollment_review import original, probe, pair
from enrollment_roster import bind, component_pins, roster
from owner import check, digest, read, save, sha


def verify_grant_to_withhold(folder, parent, executable):
    first, = folder.glob("grant-*")
    second, = folder.glob("withhold-*")
    one = probe(first,parent,executable,"grant")
    two = probe(second,parent,executable,"withhold")
    devices = pair(one,two)
    initial = read(first/"nras/jwks.json")
    following = read(second/"nras/jwks.json")
    at = two["audit"]["signed_at"]
    approved = roster(initial,following,at)
    pinned = bind(devices,approved)
    check(att.references(pinned) == att.references(devices), "changed owner measurements")
    summary = dict(key_count=len(approved),distinct_active_keys=len(devices["signers"]),
                   enrolled_at=at,commitment=digest(approved),
                   input_sha256=[sha((d/"nras/jwks.json").read_bytes()) for d in (first,second)])
    return pinned,approved,summary


def assess_snapshot(folder, pins, allowed):
    source = att.load_source(folder)
    env = att.obj(folder/"expected")
    stamp = env["Issued"]
    ctx = env["Verifier"]["Session"]
    args = dict(session=ctx,issued_at=stamp,now=stamp,max_age=50)
    restricted = component_pins(source,pins,allowed,stamp,stamp)
    result = att.assess(source,pins=restricted,**args)
    check(all(result[name]["state"] == "valid" for name in ("gpu","vm")), "invalid full record")
    for omit in ("gpu","vm"):
        subset = {k:v for k,v in source.items() if k != omit}
        active = component_pins(subset,pins,allowed,stamp,stamp)
        minimal = att.assess(subset,pins=active,**args)
        check(minimal == dict(result,**{omit:{"state":"absent"}}), "missing proof substituted")
    return next(iter(restricted["signers"]))


def controls(folder, pins, allowed):
    env = att.obj(folder/"expected")
    at = env["Issued"]
    source = att.load_source(folder)
    gpu = att.strict(source["gpu"])
    kid = gpu["fixture"]["KeyID"]
    check(len(allowed) >= 2, "insufficient controls")
    altered = copy.deepcopy(gpu)
    item, = [j for j in altered["jwks"]["keys"] if j["kid"] == kid]
    item["x5c"] = []
    rest = {k:v for k,v in allowed.items() if k != kid}
    limited = dict(pins,signers={k:v["public_key"] for k,v in rest.items()})
    for subset, base, fixed in ((source,limited,rest),
                                (dict(source,gpu=att.wire(altered,canon=True)),pins,allowed)):
        try:
            component_pins(subset,base,fixed,at,at)
        except ValueError:
            continue
        raise ValueError("unapproved issuer accepted")
    restricted = component_pins(source,pins,allowed,at,at)
    wrong = dict(restricted,gpu=dict(restricted["gpu"],UEID="other-device"))
    verdict = att.assess(source,pins=wrong,session=env["Verifier"]["Session"],
                         issued_at=at,now=at,max_age=50)
    check(verdict["gpu"]["state"] == "invalid" and verdict["vm"]["state"] == "valid",
          "device identity did not stay pinned")


def replay(state, root, checker):
    parent = original(root)[1]
    sessions = {}
    for label in ("P4","P6","P8","N10"):
        folder = state/("e10-"+label.lower())
        pins,allowed,summary = verify_grant_to_withhold(folder,parent,checker)
        sessions[label] = summary
    # The N10 diagnostics precede the historical application acquisitions.
    check(dict(pins,signers=parent["signers"]) == parent, "N10 device drift")
    used = set()
    count = 0
    for folder, hw in history.archive(state/"e10-n10",history.N10/"acquisition.json"):
        files = [folder,*sorted(folder.glob("reattest-*")),folder/"postflight"]
        check(len(files) == len(hw["attestations"]), "missing historical record")
        for d, meta in zip(files,hw["attestations"]):
            check(sha((d/"bundle").read_bytes()) == meta["verified_bundle_sha256"] and
                  sha((d/"nras/jwks.json").read_bytes()) == meta["jwks_sha256"] and
                  read(d/"expected")["Issued"] > summary["enrolled_at"], "chronology or receipt")
            kid = assess_snapshot(d,pins,allowed)
            check(parent["signers"][kid] == pins["signers"][kid], "issuer outside parent")
            used.add(kid)
            if count == 0:
                controls(d,pins,allowed)
            count += 1
    here = Path(__file__).parent
    return dict(scope="offline issuer replay",sessions=sessions,formal_observations=0,
                historical_pairs=count,vm_only=count,gpu_only=count,distinct_n10_signers=len(used),
                rejected=["unlisted signer","different certificate","different GPU identity"],
                sources={name:sha((here/name).read_bytes()) for name in
                         ("enrollment_roster.py","enrollment_roster_replay.py")},
                activated=False,may_release=False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("state","formal_p1","checker","output"):
        cli.add_argument(name,type=Path)
    args = cli.parse_args()
    save(args.output,replay(args.state,args.formal_p1,args.checker.resolve(strict=True)))
