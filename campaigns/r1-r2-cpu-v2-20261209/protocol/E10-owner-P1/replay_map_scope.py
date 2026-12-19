"""Adapt P9's session-scoped map evidence to the unchanged P1 snapshot verifier."""
from pathlib import Path
import tempfile
import re

import attempt_maps
from owner import check, read, sha


def session_pins(d, case):
    reservation = read(d/("P1-F-%02d.reserved"%case))
    values = {}
    commits = {}
    for name in ("archive-opened-identity","archive-owner-identity","device-qualified","controllers-owner.json"):
        values[name] = attempt_maps._read(d,name,commits)
    pins = values["archive-owner-identity"]
    owner = values["controllers-owner.json"]
    check(read(d/"lease.json")["scope"] == "E10-P9" and reservation["case"] == case and
          reservation["session"] == owner["session"] and
          values["device-qualified"] == {"pass":True,"maps":pins["maps"]} and
          pins == values["archive-opened-identity"] and pins["maps"] == owner["maps"] and
          pins["boot"] == owner["boot"] and pins["pod"] == owner["agent"]["pod"] and
          pins["container"] == owner["agent"]["container"],"P9 controller identity disagreement")
    return pins,commits


def verify(w, projection):
    """Use a private temporary read view. All original files remain untouched."""
    w = Path(w)
    check(w.resolve() == w and not (w/"map-pins").exists() and not (w/"map-pins").is_symlink(),
          "unexpected per-attempt map source")
    d = w.parent
    pins,commits = session_pins(d,projection["case"])
    check(pins["boot"] == read(w/"observation")["Boot"],"foreign observation")
    names = ["observation","removed-00.json","removed-01.json"]
    names += ["active","owner-launch/prepare.reply.json"] if projection["allowed"] else ["owner-refused"]
    names += [p.name for p in w.glob("sample-*") if re.fullmatch(r"sample-\d+",p.name)]
    with tempfile.TemporaryDirectory() as tmp:
        view = Path(tmp)
        for name in names:
            src = w/name
            check(src.resolve() == src and src.is_file(), "ambiguous map sample")
            dst = view/name
            dst.parent.mkdir(exist_ok=True)
            dst.write_bytes(src.read_bytes())
        identity = (d/"archive-owner-identity").read_bytes()
        check(sha(identity) == commits["archive-owner-identity"],"changed session map identity")
        (view/"map-pins").write_bytes(identity)
        checked = attempt_maps.verify(view,projection)
    check(checked["artifacts"]["map-pins"] == commits["archive-owner-identity"], "wrong map digest")
    checked["artifacts"].update({"session/"+k:v for k,v in commits.items()})
    return checked
