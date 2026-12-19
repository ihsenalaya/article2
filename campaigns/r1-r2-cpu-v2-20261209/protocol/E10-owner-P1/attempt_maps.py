"""Private supplement to attempt_replay.verify for the measured P1 host.

The independent observation is at the software boundary on the same host.
It cannot establish continuous enforcement between snapshots. A matching
digest has evidentiary value only after verification of the signed OCI reply
by attempt_replay and the D -> P chain.
"""
from pathlib import Path
import json
import re
import struct
import attempt as api

TABLES = {"cgroup_configs", "exec_rules", "file_rules", "net_rules"}


def _integer(value):
    return int(value,0) if type(value) is str else int(value)


def _bytes(values):
    return bytes(_integer(x) for x in values)


def _rows(tables, name, leaf):
    for row in tables[name]:
        if isinstance(row["key"],list):
            raw = _bytes(row["key"])
            uid = int.from_bytes(raw[:8],"little")
            key = struct.unpack_from("<IH",raw,8) if name=="net_rules" else struct.unpack_from("<Q",raw,8)[0]
            allow = _bytes(row["value"])[0]
        else:
            k = row["key"]
            uid, allow = _integer(k["cgroup_id"]), _integer(row["value"]["allow"])
            key = ((_integer(k["dest_addr_v4"]),_integer(k["dest_port"])) if name=="net_rules"
                   else _integer(k["path_hash"]))
        if uid == leaf:
            yield key,allow


def _path(s):
    v = 14695981039346656037
    for b in s.encode("utf-8"):
        v = (v ^ b) * 1099511628211 % 2**64
    return v


def _check(tables,leaf,spec,quarantine):
    api.need(set(tables)==TABLES and _override({"maps":tables},leaf)==int(quarantine),"wrong leaf mode")
    counts = {}
    for table in sorted(TABLES-{"cgroup_configs"}):
        rows = list(_rows(tables,table,leaf))
        if quarantine:
            expected = []
        elif table=="net_rules":
            api.need(spec["networkEgress"]==dict(defaultAction="deny",allowedCIDRs=["127.0.0.1/32"]),
                     "unrecognized network policy")
            expected = [((16777343,0),1)]
        else:
            paths = (spec["fileAccess"]["allowedPathPrefixes"] + spec["deviceAccess"]["allowedDevicePaths"]
                     if table=="file_rules" else spec["exec"]["allowedPaths"])
            expected = [(_path(s),1) for s in paths]
        api.need(sorted(rows)==sorted(expected) and len(rows)==len(set(rows)), "unexpected "+table)
        counts[table]=len(rows)
    return counts


def _override(snapshot, leaf):
    """Read the exact per-leaf configuration. Never infer it from status."""
    def n(v):
        return int(v, 0) if isinstance(v,str) else int(v)

    def decode(v):
        return bytes(n(x) for x in v)

    rows = []
    fields = ("enforcement_mode","exec_default_allow","file_default_allow","net_default_allow",
              "device_default_allow","benchmark_mode","deny_override")
    for record in snapshot["maps"]["cgroup_configs"]:
        row = record.get("formatted",record)
        k,v = row["key"],row["value"]
        target = n(k) if type(k) in (str,int) else int.from_bytes(decode(k),"little")
        if target != leaf:
            continue
        vector = [n(v[k]) for k in fields] if isinstance(v,dict) else list(decode(v)[:7])
        if "formatted" in record and isinstance(record.get("value"),list):
            api.need(vector == list(decode(record["value"])[:7])
                     and target == int.from_bytes(decode(record["key"]),"little"), "formatted map drift")
        rows.append(vector)
    entry, = rows
    api.need(entry[:6] == [1,0,0,0,0,0] and entry[6] in (0,1), "inactive enforcement")
    return entry[6]



def _digest(m):
    return api.sha(api.wire({k:sorted(v,key=api.wire) for k,v in m.items()}))


def _read(w,n,artifacts):
    p = Path(w)/n
    api.need(p.resolve()==Path(w).resolve()/n,"aliased map artifact")
    data = p.read_bytes()
    tag = api.sha(data)
    api.need(artifacts.setdefault(n,tag)==tag,"changing map data")

    def unique(rows):
        api.need(len(dict(rows))==len(rows),"duplicate map field")
        return dict(rows)

    return json.loads(data,object_pairs_hook=unique)


def _host(snap,o,pins):
    agent, = snap["agent"]
    ctr, = agent["status"]["containerStatuses"]
    api.need(snap["ob"]==o and snap["hub"] is False and snap["mount"]==o["OCIConfigSHA256"]
             and snap["btf"] and "bpf" in snap["lsms"] and ctr["ready"] and ctr["restartCount"]==0
             and {"lsm_exec","lsm_file_open","lsm_connect"} <= set(snap["hooks"])
             and pins["pod"] == agent["metadata"]["uid"] and pins["container"]==ctr["containerID"]
             and pins["boot"]==o["Boot"],"host or agent drift")


def verify(w, projection):
    """Call only after attempt_replay.verify. This never grants authority."""
    artifacts = {}
    read = lambda n: _read(w,n,artifacts)
    pins, o = read("map-pins"),read("observation")
    cg = int(o["Cgroup"])
    positive = projection["allowed"]
    api.need(positive is (projection["case"] in (2,3)) and set(pins["maps"])==TABLES,"map pins")
    p = read("active" if positive else "owner-refused")
    api.need(projection["verdict_sha256"]==p["status"]["attestation"]["verdictSHA256"]
             and all(projection["artifacts"][k]==v for k,v in artifacts.items() if k!="map-pins"),
             "different admission")
    records = sorted(f.name for f in Path(w).glob("sample-*") if re.fullmatch(r"sample-\d+",f.name))
    snapshots=[]
    for f in records:
        x = read(f)
        if "maps" not in x:
            continue
        _host(x,o,pins)
        snapshots.append(x)
        if positive and len(snapshots)>1 and _override(x,cg)==0:
            break
    before, last = snapshots[0], snapshots[-1]
    api.need(len(snapshots)>=2 and (positive or len(snapshots)==2),"missing boundary")
    for s in snapshots[:-1]:
        _check(s["maps"],cg,p["spec"],True)
    observed, = last["policies"]
    api.need(p["metadata"]["uid"]==observed["metadata"]["uid"] and p["spec"]==observed["spec"]
             and p["status"]["attestation"]==observed["status"]["attestation"],"other policy")
    counts = _check(last["maps"],cg,p["spec"],not positive)
    if positive:
        n = "owner-launch/prepare.reply.json"
        grant = read(n)["body"]["binding"]
        api.need(artifacts[n]==projection["artifacts"][n] and grant["maps"]==_digest(last["maps"]),
                 "unsigned map transition")
    for i in range(2):
        clean=read(f"removed-0{i}.json")
        api.need(set(clean)==TABLES and all(rows==[] for rows in clean.values()),"residual rules")
    return dict(pre_override=1,post_override=int(not positive),before_sha256=_digest(before["maps"]),
                after_sha256=_digest(last["maps"]),rule_counts=counts,empty_reads=2,artifacts=artifacts)
