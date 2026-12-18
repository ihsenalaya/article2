"""Replay the private collector.clean stream and the original map identity without discarding samples."""
import hashlib
import json
from pathlib import Path
import re

RULES=("exec_rules","file_rules","net_rules")
MAPS=RULES+("cgroup_configs",)
MAX=8
UUID=r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"


def need(ok,message):
    if not ok:
        raise ValueError(message)


def _unique(items):
    obj=dict(items)
    need(len(obj)==len(items),"duplicate JSON field")
    return obj


def _invalid(token):
    raise ValueError("nonfinite quantity")


def _load(path,expected=None):
    need(path.resolve()==path and path.is_file() and not path.is_symlink() and
         path.stat().st_nlink==1 and 0<path.stat().st_size<=64*1024*1024,"missing or indirect cleanup evidence")
    raw=path.read_bytes()
    if expected is not None:
        need(expected.get(path.name)==hashlib.sha256(raw).hexdigest(),"cleanup commitment mismatch")
    return json.loads(raw,object_pairs_hook=_unique,parse_constant=_invalid)


def identity(obj):
    need(type(obj) is dict and set(obj)=={"maps","boot","pod","container"} and
         type(obj["maps"]) is dict and set(obj["maps"])==set(MAPS),"map identity inventory")
    ids=list(obj["maps"].values())
    need(all(type(k) is int and k>0 for k in ids) and len(set(ids))==4,"ambiguous map IDs")
    need(all(type(obj[k]) is str and re.fullmatch(UUID,obj[k]) for k in ("boot","pod")) and
         obj["boot"]!=obj["pod"] and type(obj["container"]) is str and
         re.fullmatch(r"containerd://[a-f0-9]{64}",obj["container"]),"invalid agent identity")
    return obj


def validate(samples):
    """Stop at the first successful pair. Only transient configurations may precede it."""
    need(type(samples) is list and 2<=len(samples)<=MAX,"cleanup sample count")
    consecutive=0
    for i,record in enumerate(samples):
        need(type(record) is dict and set(record)==set(MAPS) and
             all(type(record[k]) is list for k in MAPS),"incomplete table inventory")
        need(all(not record[k] for k in RULES),"retired rule still present")
        configs=record["cgroup_configs"]
        need(all(type(entry) is dict and entry and "error" not in entry for entry in configs),
             "invalid configuration dump")
        consecutive=0 if configs else consecutive+1
        need(consecutive<2 or i==len(samples)-1,"unexpected samples after successful cleanup")
    need(consecutive==2,"two empty final reads required")
    return samples


def paths(w):
    w=Path(w).absolute()
    files=sorted(p for p in w.iterdir() if p.name.lower().startswith("removed-"))
    need(2<=len(files)<=MAX and [p.name for p in files]==["removed-%02d.json"%n for n in range(len(files))],
         "cleanup inventory gap, extra or noncanonical sample")
    return files


def read(w,baseline=None,*,hashes=None):
    """Recheck the acquisition identity, then return every original sample in acquisition order."""
    w=Path(w).absolute()
    base=identity(_load(w.parent/"archive-opened-identity"))
    if baseline is not None:
        need(base==identity(baseline),"running identity mismatch")
    need(identity(_load(w/"map-pins",hashes))==base,"retirement used different agent, boot or maps")
    files=paths(w)
    if hashes is not None:
        need({k for k in hashes if k.lower().startswith("removed-")}=={p.name for p in files},
             "cleanup inventory changed")
    samples=validate([_load(p,hashes) for p in files])
    need(paths(w)==files,"new removal sample during replay")
    return samples
