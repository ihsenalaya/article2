"""Private archive checks after replay_unit.replay, using the same controller imports.

No live service is contacted. The caller must pass the verified replay and
the original archive, never a public projection or a synthetic replacement.
"""
from owner import read, check, sha
from attestation import permit_verdict


def corroborate(d, review):
    case=review["case"]
    slot=f"P1-F-{case:02d}"
    ticket=read(d/(slot+".reserved"))
    closed=read(d/(slot+".verified"))
    path=d/(slot+".evidence.json")
    obs=read(path)
    check(ticket["case"]==case and ticket["slot"]==closed["slot"]==slot and
          ticket["id"]==review["attempt"] and review["evidence_sha256"]==
          closed["evidence_sha256"]==sha(path.read_bytes()),"unrelated attempt")
    w=d/obs["folder"]
    check(w.resolve().parent==d.resolve() and w.name==closed["folder"],"scope")
    auth=w/"owner"
    origin=read(w/"challenge-v1")
    ctx=origin["session"]
    manifest=read(w/"presentation-manifest")
    assessment=read(w/"component-assessment")
    projection=review["control"]
    if case in (2,3):
        receipt=read(w/"guarded-lot-verified")
    check(closed["verified"] is True and closed["id"]==ticket["id"] and
          ticket["issued_ns"]<closed["at_ns"] and obs["case"]==case and obs["slot"]==slot and
          obs["cleanup"] is True and obs["uid"]==ctx["UID"]==obs["attestation"]["podUID"] and
          obs["material"]==manifest and obs["execution"]==read(w/"execution.json") and
          obs["opa"]==read(auth/"opa.json"),"ledger or observation mismatch")
    from attestation import permit_verdict
    expected_components=permit_verdict(assessment,ctx)
    att=obs["attestation"]
    check(att==read(w/("active" if case<4 else "owner-refused"))["status"]["attestation"] and
          att["challengeSHA256"]==origin["challenge"],"status or challenge mismatch")
    for name in ("vm","gpu"):
        comp=expected_components[name.upper()]
        projected=dict(state=comp["State"])
        for attr in ("EvidenceSHA256","ReferenceSHA256"):
            if attr in comp:
                projected[attr[0].lower()+attr[1:]]=comp[attr]
        check(projected==att[name]==projection[name],"observation mismatch "+name)
    if case in (2,3):
        check(obs["workload"]["t_sha256"]==receipt["report_sha256"] and
              obs["workload"]["outputs_sha256"]==receipt["outputs_sha256"],"lot linkage")
    return dict(case=case,attempt=ticket["id"],evidence_sha256=review["evidence_sha256"],
                issued_ns=ticket["issued_ns"],closed_ns=closed["at_ns"],cleanup=obs["cleanup"],
                boundary_begin_s=projection["first_utc"],boundary_end_s=projection["last_utc"],
                first_exec_ns=projection["first_exec_ns"],leader_exit_ns=projection["leader_exit_ns"],
                stage=projection["stage"],registration_sha256=sha((d/(slot+".reserved")).read_bytes()),
                closure_sha256=sha((d/(slot+".verified")).read_bytes()))
