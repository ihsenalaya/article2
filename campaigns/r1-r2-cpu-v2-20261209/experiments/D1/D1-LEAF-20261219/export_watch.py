"""Additional read-only, scoped exporter inventory. Run alongside acquisition on the supervisor."""
import json
import os
import time
from pathlib import Path
import peer
from design import A,B,encode,need
import transport as t


def snapshot(folder, agents, stage):
    rows={}
    for pod in peer.pods():
        m,s=pod["metadata"],pod["spec"]
        node=s["nodeName"]
        if node not in (A,B) or m["uid"]!=agents[node+"/tetragon"]["uid"]:
            continue
        row,=[c for c in pod["status"]["containerStatuses"] if c["name"]=="export-stdout"]
        rows[node]=dict(uid=m["uid"],name=m["name"],**{k:row[k] for k in (
            "ready","containerID","imageID","restartCount","state")})
    need(set(rows)=={A,B},"exporter roster")
    dest=folder/("export-"+stage+".json")
    tmp=dest.with_suffix(".part")
    with tmp.open("xb") as f:
        f.write(encode(dict(utc=time.time(),rows=rows))+b"\n")
    tmp.rename(dest)
    print(time.asctime(),folder.name,stage,[v["ready"] for v in rows.values()],flush=True)


def watch():
    private=Path(os.environ["D1_PRIVATE"])
    root=Path(os.environ["D1_PUB"])/"sessions"/private.name
    while not (root/"restored.json").exists() and time.time()<json.loads((private/"lease.json").read_bytes())["start_cutoff"]:
        if (private/"installed").exists():
            for path in (root/"attempts").glob("*/peer-agents.json"):
                folder=path.parent
                if (folder/"result.json").exists():
                    continue
                for target,stage in [("peer-agents.json","before"),("first.json.gz","middle"),("second.json.gz","after")]:
                    if (folder/target).exists() and not (folder/("export-"+stage+".json")).exists():
                        try:
                            snapshot(folder,json.loads(path.read_bytes()),stage)
                        except Exception as exc:
                            print(time.asctime(),type(exc).__name__,flush=True)
                            t.close()
        time.sleep(2)


if __name__=="__main__":
    try:
        watch()
    finally:
        t.close()
