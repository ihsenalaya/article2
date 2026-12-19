"""Dry run on private P8 records using the staged P9 controller and ephemeral test identities."""
import argparse
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def rehearse(stage, tools, live, host):
    sys.path.insert(0,str(stage))
    import attestation as att
    import attestation_live as verifier
    import campaign
    import p1_adapter as adapter
    import session_enrollment as en
    from owner import read, digest, sha, wire, save, freeze, check
    from rehearsal import public
    for mod in (adapter,verifier,en,att):
        check(Path(mod.__file__).resolve().parent == stage.resolve(),"wrong controller package")
    root = tools/"formal-p1"
    w, = live.glob("vllm-*")
    ctx = read(live/"controllers-diagnostics.json")
    lease = read(live/"lease.json")
    check(lease["scope"] == "E10-P8" and read(live/"view.json")["status"] == "PowerState/deallocated",
          "historical session required")
    cutoff = read(live/"step-switch.reserved")["utc"]
    original,parent,previous = en.original(root)
    check(campaign.pin(tools/"opa") == original["pins"], "unexpected parent tools")
    pins,facts = en.qualify(live,parent,stage/"check-enrollment",ctx["session"],ctx["boot"],
                           lease["start"],cutoff)
    mapping = read(w/"mapping")
    allocation = sha(wire(mapping,True))
    leaf = read(w/"pin")["leaf"]
    base,ref = read(host/"enrollment-pin.json"),read(host/"enrolled-a2.json")
    try:
        verifier._validate_target(mapping,allocation,leaf,parent,base,ref)
    except att.Invalid:
        pass
    else:
        raise ValueError("P8 incident no longer reproduced")
    en.check_mapping(pins,mapping,ctx["session"])
    verifier._validate_target(mapping,allocation,leaf,pins,base,ref)
    checks = []
    for arm in ("grant","withhold"):
        d, = live.glob(arm+"-*")
        source = att.load_source(d)
        env = read(d/"expected")
        issued = env["Issued"]
        for omit in (None,"gpu","vm"):
            selected,_ = att.present(source,omit)
            result = verifier._assessment(selected,pins,env["Verifier"]["Session"],
                                          issued,issued,issued,50)
            check(all(result[k]["state"] == ("absent" if k == omit else "valid")
                      for k in ("vm","gpu")), "unexpected presentation result")
            checks.append(dict(arm=arm,omitted=omit,vm=result["vm"]["state"],gpu=result["gpu"]["state"]))
    # The synthetic owner replaces both production identities for this exercise.
    # No signed session record survives outside the isolated temporary directory.
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        folder = work/"owner-enrollment"
        folder.mkdir()
        (folder/"used").mkdir()
        key = Ed25519PrivateKey.generate()
        principals = {"model-owner":public(key),"reader":public(Ed25519PrivateKey.generate())}
        info = dict(original,keys=principals)
        baseline = freeze(att.references(parent),{v:k for k,v in principals.items()})
        test_lease = dict(lease,scope="E10-P9")
        save(work/"lease.json",test_lease)
        save(work/"archive-owner-identity",dict(boot=ctx["boot"]))
        c = SimpleNamespace(d=work,session=ctx["session"])
        stamp = int(cutoff*10**9)
        plan,frozen = en.make_record(info,baseline,pins,facts,test_lease,stamp)
        checksum = digest(frozen)
        for name,obj in (("freeze",frozen),("anchors",pins),("plan",plan),("diagnostics",facts),
                         ("signature",dict(value=key.sign(en.DOMAIN+wire(frozen)).hex()))):
            save(folder/(name+".json"),obj)
        rows = []
        test_paths = (folder,tools/"opa",tools/"bin",info)
        with patch.object(adapter,"paths",return_value=test_paths), \
             patch.object(campaign,"principal",return_value=key), \
             patch.object(en,"original",return_value=(info,parent,baseline)), \
             patch.object(en,"time",SimpleNamespace(time_ns=lambda:stamp+100)):

            for case in range(2,8):
                selected,checked_plan,record = en.current(c,root,checksum,stamp+case)
                en.check_mapping(selected,mapping,ctx["session"])
                here = folder/str(case)
                here.mkdir()
                _,_,required = adapter.decide_opa(here,case,"rehearsal-"+str(case),mapping,
                                                allocation,checked_plan,record)
                fields = plan["cases"][str(case)]
                check(all(required[k] == value for k,value in fields.items()), "owner obligations")
                rows.append(dict(case=case,profile=required["profile"],opa_allow=read(here/"opa.json")["allow"],
                                 requirements_match=True))
    return dict(scope="private P8 replay with staged P9 code",physical_attempts=0,
                ephemeral_signer=True, simulated_lease=True, parent_target_rejected=True,
                candidate_target_accepted=True,hardware_verdict=False,may_release=False,
                case_checks=rows,diagnostic_subsets=checks,issuer_count=len(pins["issuer_roster"]),
                source_sha256={name:sha((stage/name).read_bytes()) for name in
                  ("p1_adapter.py","attestation_live.py","session_enrollment.py",
                   "enrollment_review.py","enrollment_roster.py","check-enrollment")})


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("controller","tools","archive","baseline","output"):
        cli.add_argument(name,type=Path)
    a = cli.parse_args()
    report = rehearse(a.controller.resolve(),a.tools.resolve(),a.archive.resolve(),a.baseline.resolve())
    from owner import save
    save(a.output,report)
