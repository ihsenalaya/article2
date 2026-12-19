"""One owner-authorized enrollment per P9 boot. The application cannot select pins."""
import datetime as dt
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import campaign
from attestation import references
from enrollment_review import NRAS_INTERMEDIATE, PARENT, invariant, original, review
from enrollment_roster import bind, roster
from owner import check, digest, freeze, read, save, sha, wire

DOMAIN = b"RuntimeGuard/owner-enrollment/P9/v1\0"
CHECKER = "198141b94c7fefe6fd0fe0e1079398100791993c51843edc964baacbd9bc4895"
RULE = dict(scope="E10-P9",parent=PARENT,order=["grant","withhold"],cases=list(range(2,8)),
            identity="one VM, boot, node, GPU UUID, UEID, certificate chain and VCEK",
            issuer="intersection of certified diagnostic JWKS entries",nras=NRAS_INTERMEDIATE,
            checker=CHECKER,hardware_age_seconds=50,probe_pair_seconds=180)


def qualify(folder, parent, executable, session, boot, start, now):
    """Reuse the two controller probes, never an application dossier or a third probe."""
    check(sha(executable.read_bytes()) == CHECKER,"unexpected platform checker")
    opened = read(folder/"controllers-diagnostics.json")
    check(opened["session"] == session and opened["boot"] == boot ==
          read(folder/"archive-opened-identity")["boot"], "diagnostic controller drift")
    receipt = read(folder/"probe-qualified")
    check(start <= dt.datetime.fromisoformat(receipt["utc"].replace("Z","+00:00")).timestamp()+1
          <= now+1, "wrong diagnostic window")
    candidate, facts = review(folder,parent,executable)
    sources = []
    node = None
    for arm, result in zip(RULE["order"],facts["diagnostics"],strict=True):
        probe, = folder.glob(arm+"-*")
        check(probe.parent == folder and probe.is_dir() and not probe.is_symlink() and
              result["arm"] == arm and int(start) <= result["issued"] <= result["signed_at"] <= now,
              "probe outside active reservation")
        ctx = read(probe/"verifier")["Session"]
        check(ctx["ID"] == session and read(probe/"mapping")["Boot"] == boot
              and (node is None or node == ctx["Node"]), "foreign probe")
        node = ctx["Node"]
        sources.append(probe)
    check(receipt["folders"] == [p.name for p in sources],"wrong qualified probes")
    allowed = roster(*(read(p/"nras/jwks.json") for p in sources),int(now))
    pins = bind(candidate,allowed)
    invariant(parent,pins)
    pins.update(issuer_roster=allowed,allocation=dict(session=session,boot=boot,node=node))
    return pins,facts


def make_record(info, base_plan, pins, facts, lease, stamp):
    """Freeze the workload, all six profiles and the exact device in a single commitment."""
    plan = freeze(references(pins),base_plan["principals"])
    check(plan["workload"] == base_plan["workload"] and plan["rego"] == base_plan["rego"] and
          plan["cases"]["2"] == base_plan["cases"]["2"] and
          plan["cases"]["3"]["vm_pcr_sha256"] == base_plan["cases"]["3"]["vm_pcr_sha256"],
          "parent control changed")
    for number,case in plan["cases"].items():
        old = base_plan["cases"][number]
        check(set(case) == set(old) and all(case[k] == old[k] for k in old if k!="gpu_ueid_sha256"),
              "unapproved requirement change")
    check(lease["scope"] == RULE["scope"] and
          lease["start"] <= stamp/1e9 < lease["deadline"] <= lease["expires"]-900 and
          lease["expires"]-lease["start"] == 4500 and lease["usd"] == 8.73, "lease window")
    frozen = dict(study="E10-owner-P1/P9",parent=PARENT,rule_sha256=digest(RULE),
                  source="independent device probes before case 2",allocation=pins["allocation"],
                  frozen_ns=stamp,expires=lease["deadline"],lease_sha256=digest(lease),
                  diagnostics_sha256=digest(facts),trust_sha256=digest(pins),
                  owner_sha256=digest(plan),keys=info["keys"],pins=info["pins"],expected=info["expected"])
    return plan,frozen


def seal(controller,root):
    folder = controller.d
    info,parent,plan = original(root)
    lease = read(folder/"lease.json")
    check(folder.name == "e10-p9" and lease["scope"] == RULE["scope"] and
          read(folder/"single-entry")["owner_freeze"] == PARENT and
          read(folder/"single-entry")["rule_sha256"] == digest(RULE) and
          not any(folder.glob("P1-F-*")) and not any(folder.glob("vllm-*")) and
          not any((folder/f).exists() for f in ("step-switch.reserved","stop","off")),
          "enrollment must precede application switch")
    stage = folder/"owner-enrollment"
    stage.mkdir(mode=0o700,exist_ok=False)
    boot = read(folder/"archive-opened-identity")["boot"]
    pins,facts = qualify(folder,parent,controller.s/"check-enrollment",controller.session,
                         boot,lease["start"],time.time())
    plan,frozen = make_record(info,plan,pins,facts,lease,time.time_ns())
    check(controller.valid()>1800 and not (folder/"stop").exists(), "insufficient enrollment reserve")
    actor = campaign.principal(root,info,"model-owner")
    signature = actor.sign(DOMAIN+wire(frozen)).hex()
    for name,obj in (("diagnostics",facts),("anchors",pins),("plan",plan),("freeze",frozen),
                     ("signature",dict(value=signature))):
        save(stage/(name+".json"),obj)
    return digest(frozen)


def validate(stage, info, base_plan, lease, session, boot, commitment, stamp):
    """Verify the immutable signed record before using any candidate data."""
    frozen = read(stage/"freeze.json")
    check(digest(frozen) == commitment and frozen["parent"] == PARENT and
          frozen["rule_sha256"] == digest(RULE) and frozen["allocation"]["session"] == session and
          frozen["allocation"]["boot"] == boot and frozen["frozen_ns"] < stamp and
          stamp/1e9 < frozen["expires"], "foreign, late or expired enrollment")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(info["keys"]["model-owner"])).verify(
        bytes.fromhex(read(stage/"signature.json")["value"]),DOMAIN+wire(frozen))
    pins = read(stage/"anchors.json")
    facts = read(stage/"diagnostics.json")
    check(digest(pins) == frozen["trust_sha256"] and digest(facts) == frozen["diagnostics_sha256"],
          "signed input drift")
    plan,record = make_record(info,base_plan,pins,facts,lease,frozen["frozen_ns"])
    check(wire(frozen) == wire(record) and plan == read(stage/"plan.json"), "enrollment drift")
    return pins,plan,frozen


def current(controller,root,commitment,stamp):
    info,parent,plan = original(root)
    folder = controller.d
    check(not (folder/"stop").exists() and not (folder/"off").exists(), "closed enrollment")
    boot = read(folder/"archive-owner-identity")["boot"]
    pins,plan,record = validate(folder/"owner-enrollment",info,plan,read(folder/"lease.json"),
                                controller.session,boot,commitment,stamp)
    # Session metadata is separately signed. Compare exactly the platform record
    # to the parent, including every stable VM, T and GPU software field.
    check(set(pins) == set(parent) | {"allocation","issuer_roster"} and
          pins["signers"] == {k:v["public_key"] for k,v in pins["issuer_roster"].items()},
          "unexpected session scope")
    invariant(parent,{k:pins[k] for k in parent})
    check(stamp <= time.time_ns() < record["expires"]*10**9, "expired controller")
    return pins,plan,record


def check_mapping(pins,mapping,session):
    scope = pins["allocation"]
    check(session == scope["session"] and mapping["Boot"] == scope["boot"] and
          mapping["Node"] == scope["node"] and mapping["VM"] == pins["vm"]["VM"] and
          mapping["UEID"] == pins["gpu"]["UEID"] and
          sha(mapping["GPU"].encode()) == pins["gpu_uuid_sha256"], "assigned device changed")
