"""Check the closed, interrupted and retrospective streams against API receipts."""
import hashlib
import json
from pathlib import Path
import sys
from exercise import CRD, HERE, IMAGE, NS, require


def read(root, name):
    raw = (root / (name+".jsonl")).read_bytes()
    require(raw.endswith(b"\n"), "Unterminated journal")
    return [json.loads(row) for row in raw.splitlines()]


def key(meta):
    return (meta["uid"], meta["namespace"], meta["name"],
            meta["labels"]["step"], meta["resourceVersion"])


def check(root):
    session = json.loads((root/"session.json").read_bytes())
    require(session["image"] == IMAGE and session["cluster_removed"] is True, "Cluster")
    require(session["crd_sha256"] == hashlib.sha256(CRD.read_bytes()).hexdigest(), "CRD")
    require(session["collector"]+"  images/collect-evidence" in
            (HERE.parent/"local/binaries.sha256").read_text().splitlines(), "Binary")
    require(session["interrupted"] == -9 and session["overwrite_refused"] is True
            and session["relist"] == session["retry"] == 0, "Process status")
    def expected(name):
        events = [key(json.loads((root/(name+"-"+step+".json")).read_bytes())) for step in "123"]
        require(all(e[:4] == (events[0][0], NS, name, str(i)) for i,e in enumerate(events,1))
                and len({e[4] for e in events}) == 3, "API acknowledgements")
        return events
    a, b = expected("fixture-a"), expected("fixture-b")
    require(a[0][0] != b[0][0] and session["requested_cursor"] == a[0][4], "Attempt identity")
    for name, types, keys in (
            ("interrupted", ["LIST_START","WATCH_OPEN","ADDED"], a[:1]),
            ("relist", ["LIST_START","SNAPSHOT","WATCH_OPEN","COLLECTION_STOPPED"], a[-1:]),
            ("retrospective", ["MODIFIED","MODIFIED"], a[1:]),
            ("retry", ["LIST_START","WATCH_OPEN","ADDED","MODIFIED","MODIFIED","COLLECTION_STOPPED"], b)):
        rows = read(root, name)
        require([r["type"] for r in rows] == types, "Unexpected events in "+name)
        objects = [r for r in rows if "object" in r]
        require([key(r["object"]["metadata"]) for r in objects] == keys, "Revision mismatch in "+name)
        if name != "retrospective":
            require([r["resource_version"] for r in objects] == [e[4] for e in keys], "Cursor mismatch")
    return dict(acknowledged=len(a)+len(b), interrupted_live=len(a[:1]), interrupted_complete=False,
                relist_markers=[a[-1][3]], relist_missing_intermediate=[a[1][3]],
                retrospective_markers=[e[3] for e in a[1:]], retry_live=len(b),
                retry_complete=True, formal_repetitions=0)


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
