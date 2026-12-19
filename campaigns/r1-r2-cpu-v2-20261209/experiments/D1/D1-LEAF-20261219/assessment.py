"""Independent replay of ordinary D1 identity and permitted marker observations."""
import base64
import collections
import json
from pathlib import Path
import design as d
from design import need, digest, encode, A, B
from verify import stage,load


def active(state):
    return state.get("state")=="TP_STATE_ENABLED"


def match_event(row,req,node,name,uid,cid):
    e=row.get("process_lsm",{})
    p=e.get("process",{}).get("pod",{})
    container=p.get("container",{})
    return (row.get("node_name")==node and e.get("policy_name")=="d1-"+req["id"] and
            p.get("namespace")==req["namespace"] and p.get("name")==name and p.get("uid")==uid and
            container.get("id")==cid and container.get("name")=="workload" and
            e.get("function_name")=="file_open")


def evaluate(req,shot,side,hosts):
    tool=req["tool"]
    rg=tool=="runtimeguard"
    node=req[side]
    names=set(req["names"])
    scope=shot["scope"]
    need(scope["clock"]=="CLOCK_MONOTONIC" and scope["boot"]==hosts[node]["boot"]
         and scope["node"]==node,"local clock")
    for key in ("created","pods","final","reads"):
        need(names==set(shot[key]),"coverage "+key)
    need(shot["elapsed_ns"]>=40_000_000_000,"observation delay")
    by={leaf["name"]:leaf for leaf in scope["entries"]}
    need(names==set(by) and len(by)==len(scope["entries"]),"leaves")
    if rg:
        rt=stage(req,shot,side,hosts)
    else:
        pre,post=shot["peer"],shot["peer_after"]
        need(pre["uid"]==post["uid"] and pre["generation"]==post["generation"] and
             pre["spec"]==post["spec"] and set(pre["nodes"])==set(post["nodes"])=={A,B},"peer revision")
        need(pre["spec"]["podSelector"]["matchLabels"]["batch"]==req["id"],"policy scope")
    states={}
    for n in req["names"]:
        obs=by[n]
        pod=shot["pods"][n]
        uid=pod["metadata"]["uid"]
        cid=obs["cid"]
        expected=d.pod(req,n,node)
        need(shot["created"][n]["metadata"]["uid"]==uid and obs["uid"]==uid,"Pod UID")
        need(obs["container"]=="workload" and obs["populated"] and obs["leaf_id"]>0 and
             uid.replace("-","_") in obs["path"] and cid.split("//")[-1] in obs["path"] and
             scope["begin_ns"]<=obs["at_ns"]<=obs["until_ns"]<=scope["end_ns"],"local identity")
        for v in (pod,shot["final"][n]):
            m,s=v["metadata"],v["spec"]
            c,=v["status"]["containerStatuses"]
            app,=s["containers"]
            mount,=app["volumeMounts"]
            volume,=s["volumes"]
            need((m["name"],m["uid"],m["namespace"],m["labels"])==(n,uid,req["namespace"],expected["metadata"]["labels"])
                 and s["nodeName"]==node and s["automountServiceAccountToken"] is False
                 and app["image"]==d.IMAGE and app["command"]==["/bin/sleep","780"]
                 and app["securityContext"]["runAsNonRoot"] and not app["securityContext"]["allowPrivilegeEscalation"]
                 and mount["mountPath"]==d.PATH and mount["readOnly"] and mount["subPath"]=="d1-allowed.txt"
                 and mount["name"]==volume["name"]=="public-fixture" and volume["configMap"]["name"]=="d1-public"
                 and c["containerID"]==cid and c["restartCount"]==0 and "running" in c["state"]
                 and v["status"]["phase"]=="Running","Pod runtime")
        read=shot["reads"][n]
        output=base64.b64decode(read["output"],validate=True)
        need(read["uid"]==uid and read["container_id"]==cid and read["path"]==d.PATH and
             read["bytes"]==len(output) and read["sha256"]==digest(output),"marker receipt")
        row=dict(attempt=req["id"],phase=req["phase"],tool=tool,placement=req["kind"],rep=int(n[-2:]),
                 side=side,namespace=req["namespace"],name=n,worker=node,uid=uid,cid=cid,boot=scope["boot"],
                 leaf=obs["leaf_id"],image=c["imageID"],clock_ns=obs["at_ns"],elapsed_ns=shot["elapsed_ns"],
                 exit_code=read["exit"],bytes=read["bytes"],allowed=read["exit"]==0 and output==d.MARKER,
                 policy_uid=None,policy_active=None,mode=None,generation=None,signature=None,linked=None,
                 policy_decision=None,verification=None,report_leaf=None,decision_uid=None,
                 report_uid=None,report_label=None,listed_leaf=None,observer_events=None)
        if rg:
            q=rt[n]
            status=shot["policies"][n]["status"]
            row.update(policy_uid=q["policy_uid"],policy_active=q["active"],mode=q["mode"],
                       generation=q["generation"],signature=q["signature"],linked=q["linked"],
                       policy_decision=status.get("decision"),verification=" ".join(
                        e["reason"] for e in status.get("conditions",[]) if e["type"]=="Verified"),
                       report_leaf=q["report_leaf"],listed_leaf=q["applied_leaf"],decision_uid=q["decision_uid"],
                       report_uid=q["report_uid"],report_label=q["authorization"])
        else:
            before,after=pre["nodes"][node],post["nodes"][node]
            hits=sum(match_event(e,req,node,n,uid,cid) for e in shot["events"])
            row.update(policy_uid=pre["uid"],generation=pre["generation"],mode=before.get("mode"),
                       policy_active=active(before) and active(after) and before.get("id")==after.get("id"),
                       policy_decision=before.get("state"),observer_events=hits)
        states[n]=row
    for field in ("uid","cid","leaf"):
        need(len({v[field] for v in states.values()})==len(names),"shared "+field)
    return states


def pair(req,a,b):
    rg=req["tool"]=="runtimeguard"
    identity=(a["name"]==b["name"] and a["namespace"]==b["namespace"] and a["uid"]!=b["uid"]
              and a["cid"]!=b["cid"] and (a["boot"],a["leaf"])!=(b["boot"],b["leaf"])
              and a["worker"]==A and b["worker"]==req["second"])
    policy=(a["policy_active"] and b["policy_active"] and
           (a["policy_uid"]!=b["policy_uid"])==rg)
    linked=(a["linked"] and b["linked"] and a["decision_uid"]!=b["decision_uid"]) if rg else None
    return dict(tool=req["tool"],placement=req["kind"],rep=a["rep"],attempt=req["id"],name=a["name"],
                identity=identity,allowed_pair=a["allowed"] and b["allowed"],policy_pair=policy,
                linked_pair=linked,observed_pair=None if rg else a["observer_events"]>0 and b["observer_events"]>0,
                first_uid=a["uid"],second_uid=b["uid"])


def read_pair(folder):
    req=load(folder/"plan.json")
    need(req==d.request(req["tool"],req["kind"],req["phase"],folder.name),"enrollment")
    cm=load(folder/"fixture.json")
    need(cm["immutable"] and cm["data"]=={"d1-allowed.txt":d.MARKER.decode()} and
         cm["namespace"]==req["namespace"],"fixture")
    hosts=load(folder.parent.parent/"hosts.json")
    a,b=[evaluate(req,load(folder/(s+".json.gz")),s,hosts) for s in ("first","second")]
    need(load(folder/"retired.json")["clean"],"retirement")
    return [pair(req,a[n],b[n]) for n in req["names"]],[*a.values(),*b.values()]
