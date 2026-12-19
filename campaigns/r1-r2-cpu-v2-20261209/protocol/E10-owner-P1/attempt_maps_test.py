"""Read-only development replay of historical map bytes. No P1 outcomes."""
import argparse
import copy
from tempfile import TemporaryDirectory
from pathlib import Path
import attempt_maps as maps
from attempt import need, wire, sha

def synthetic(o,p,pins,before,after):
    """Exercise the map-only projection using an explicitly synthetic verdict. No signature checks here."""
    for positive in (True,False):
        with TemporaryDirectory() as work:
            w=Path(work)
            projection=dict(case=2 if positive else 7,allowed=positive,verdict_sha256="simulated",artifacts={})
            def put(name,obj):
                raw=wire(obj)
                projection["artifacts"][name]=sha(raw)
                (w/name).write_bytes(raw)
            latest=copy.deepcopy(after if positive else before)
            policy=dict(metadata=p["metadata"],spec=p["spec"],status=dict(attestation=dict(verdictSHA256="simulated")))
            latest["policies"]=[policy]
            put("sample-1",before)
            put("sample-2",latest)
            put("active" if positive else "owner-refused",policy)
            put("map-pins",pins)
            put("observation",o)
            for k in (0,1):
                put(f"removed-0{k}.json",{t:[] for t in maps.TABLES})
            if positive:
                (w/"owner-launch").mkdir()
                put("owner-launch/prepare.reply.json",dict(body=dict(binding=dict(maps=maps._digest(after["maps"])))))
            result=maps.verify(w,projection)
            need(result["post_override"]==int(not positive),"bad state")


def main(root):
    count=0
    for i in range(11):
        artifacts={}
        read0=lambda n:maps._read(root,n,artifacts)
        trial="N10-Q-violation-01" if not i else f"D1-F-violation-{i:02}"
        w=root/read0(trial+".verified")["folder"]
        read=lambda n:maps._read(w,n,artifacts)
        o,p,pins=map(read,("observation","active","map-pins"))
        cg=int(o["Cgroup"])
        before=False
        for f in sorted(w.glob("sample-*")):
            snap = read(f.name)
            if "maps" not in snap:
                continue
            maps._host(snap,o,pins)
            deny = bool(maps._override(snap,cg))
            maps._check(snap["maps"],cg,p["spec"],deny)
            if not deny:
                break
            before=snap
        else:
            raise ValueError("missing grant")
        need(before,"missing hold")
        if not i:
            synthetic(o,p,pins,before,snap)
        for table in sorted(maps.TABLES):
            m=copy.deepcopy(snap["maps"])
            m[table]=[]
            try:
                maps._check(m,cg,p["spec"],False)
            except ValueError:
                count+=1
            else:
                raise ValueError("accepted absent table")
    print("N10 launch boundaries replayed",11,"missing table checks",count,"new P1 trials",0)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("archive",type=Path)
    main(cli.parse_args().archive)
