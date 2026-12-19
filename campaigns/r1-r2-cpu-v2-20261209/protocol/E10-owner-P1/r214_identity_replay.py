"""Reproduce the two identity screens on archived inputs. No transport or hardware calls."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock

from owner import check, digest, read, sha
from r214_identity import after_identify, before_upload, reference
from r214_identity_stage import install

HERE = Path(__file__).resolve().parent
SOURCES = ("r214_identity.py","r214_identity_stage.py","r214_identity_test.py","r214_identity_replay.py")


def replay(state, root, preflight):
    freeze = read(root/"freeze.json")
    check(digest(freeze) == preflight["owner_freeze_sha256"], "owner freeze drift")
    enrolled = reference(root,freeze)
    anchors = read(root/"anchors.json")
    build = state/"e10-p8-build"
    manifest = build/"frozen.json"
    check(sha(manifest.read_bytes()) == preflight["private_source_manifest_sha256"], "changed build")
    pins = read(manifest)
    source = build/"out/controller"
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp)
        for name in ("series_p8.py","commissioning_private.py","p1_adapter.py"):
            pin, = [v for k,v in pins.items() if k.endswith("/out/controller/"+name)]
            check(pin == sha((source/name).read_bytes()), "changed private input")
            shutil.copyfile(source/name,staged/name)
        install(staged,"series_p8.py",root)
        staged_sha256 = {p.name:sha(p.read_bytes()) for p in staged.iterdir()}
    observations = {}
    uuids, ueids = set(), set()
    for label in ("N10","P4","P6","P8"):
        folder = state/("e10-"+label.lower())
        uuid = read(folder/"identity/uuid")
        claim, = read(folder/"identity/local")["claims"]
        uuids.add(uuid.lower().replace("-",""))
        ueids.add(claim["ueid"].lower().replace("-",""))
        mappings = [read(f) for f in folder.glob("vllm-*/mapping")]
        check(mappings and all((m["GPU"],m["UEID"],m["VM"]) ==
              (uuid,claim["ueid"],anchors["vm"]["VM"]) for m in mappings), "mapping disagreement")
        events = []
        c = SimpleNamespace(d=folder,note=lambda event,**v:events.append((event,v)))
        query = Mock(return_value=(uuid+"\n").encode())
        def run(fn, *args):
            try:
                fn(*args)
            except ValueError as exc:
                if not str(exc).startswith(("GPU UUID differs from frozen", "GPU identity differs from frozen")):
                    raise
                return False
            return True
        early = run(before_upload,query,c.note,enrolled.uuid_sha256)
        # Run the second screen independently even when the first would have stopped the session.
        local = run(after_identify,c,enrolled)
        check(query.call_count == 1 and [name for name,_ in events] == ["gpu-identity-screen"]*2
              and early == events[0][1]["uuid_matches"] == events[1][1]["uuid_matches"]
              and local == (early and events[1][1]["ueid_matches"]), "inconsistent screens")
        observations[label] = dict(before_upload_pass=early,after_identify_pass=local,
                                   ueid_matches=events[1][1]["ueid_matches"],
                                   local_matches_mapping=True,vm_id_matches=True)
    return dict(offline_only=True,reservations=0,formal_observations=0,
                uuid_input="archived identify output",distinct_uuids=len(uuids),distinct_ueids=len(ueids),
                observations=observations,staged_sha256=staged_sha256,
                manifest_sha256=preflight["private_source_manifest_sha256"],
                source_sha256={name:sha((HERE/name).read_bytes()) for name in SOURCES})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("state",type=Path)
    cli.add_argument("formal_p1",type=Path)
    cli.add_argument("preflight",type=Path)
    args = cli.parse_args()
    print(json.dumps(replay(args.state,args.formal_p1,read(args.preflight)),indent=2,sort_keys=True))
