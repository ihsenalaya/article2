"""Join the two independent snapshots of each positive lifecycle observation."""
import json
from pathlib import Path
import gzip
import design
from design import A,B,IMAGE,PINS,HERE,need,digest,encode,request,OBS
from report_check import verify_report

AGENT=json.loads((HERE/"images.json").read_bytes())["agent"]


def ready(pol):
    m,s=pol["metadata"],pol["status"]
    gen=m["generation"]
    return (s.get("decision")=="active" and s.get("verificationStatus")=="Verified" and
            gen==s.get("appliedPolicyGeneration")==s.get("observedGeneration") and
            any(e["type"]=="EnforcementReady" and e["status"]=="True" and e.get("observedGeneration")==gen
                for e in s.get("conditions",[])))


def stage(req,shot,side,hosts):
    node=req[side]
    check_names=set(req["names"])
    ns=req["namespace"]
    extra=side=="second" and req["kind"]=="extra"
    scopes=shot["scope"]
    need(scopes["node"]==node and scopes["boot"]==hosts[node]["boot"] and
         scopes["clock"]=="CLOCK_MONOTONIC","scope observer")
    for section in ("pods","final","policies","decisions","issued","reports"):
        need(set(shot[section])==check_names,"object coverage "+section)
    leaves={(i["name"],i["container"]):i for i in scopes["entries"]}
    need(len(leaves)==len(scopes["entries"])==len(check_names)*(2 if extra else 1),"leaf roster")
    result={}
    for name in req["names"]:
        target=dict(namespace=ns,name=name)
        resource=design.placement(req,name,side)
        pod=shot["pods"][name]
        uid=pod["metadata"]["uid"]
        current={}
        for obj in (pod,shot["final"][name]):
            need(obj["metadata"]["name"]==name and obj["metadata"]["namespace"]==ns and obj["metadata"]["uid"]==uid
                 and obj["spec"]["nodeName"]==node and obj["status"]["phase"]=="Running"
                 and obj["spec"]["automountServiceAccountToken"] is False,"Pod observation")
            for key,cn in [("containerStatuses","workload")]+([("ephemeralContainerStatuses","observer")] if extra else []):
                c,=obj["status"][key]
                item=leaves[(name,cn)]
                need(c["name"]==cn and "running" in c["state"] and c["containerID"]==item["cid"] and item["uid"]==uid
                     and item["populated"] and item["leaf_id"]>0 and item["parent_id"]>0 and
                     uid.replace("-","_") in item["path"] and item["cid"].split("//")[-1] in item["path"]
                     and scopes["begin_ns"]<=item["at_ns"]<=item["until_ns"]<=scopes["end_ns"],"container observation")
                source="containers" if cn=="workload" else "ephemeralContainers"
                spec,=obj["spec"][source]
                need(spec["image"]==IMAGE and spec["name"]==cn and spec["command"][0]=="/bin/sleep"
                     and spec["securityContext"]["runAsNonRoot"] and not spec["securityContext"]["allowPrivilegeEscalation"],
                     "workload identity")
                current[cn]=c
        selected="observer" if extra else "workload"
        c=current[selected]
        local=leaves[(name,selected)]
        pol=shot["policies"][name]
        dec=shot["decisions"][name]
        issued=shot["issued"][name]
        t=shot["reports"][name]
        m,s,st=pol["metadata"],pol["spec"],pol["status"]
        g=m["generation"]
        report=verify_report(t,PINS[node],namespace=ns,name=name,uid=uid,node=node,generation=g,policy_name=resource)
        deriv=s.get("derivation",{})
        b=s.get("binding",{})
        refs=(dec["spec"].get("targetRef")==s.get("targetRef")==target
              and s.get("placementDecisionRef")==dict(namespace=ns,name=resource)
              and m["namespace"]==dec["metadata"]["namespace"]==ns and t["metadata"]["namespace"]==OBS
              and dec["metadata"]["name"]==m["name"]==resource)
        placement=(issued["pod_uid"]==uid==b.get("podUID") and
                   issued["obj"]["metadata"]["uid"]==dec["metadata"]["uid"] and
                   bool(issued.get("canonical_sha256")) and issued.get("canonical_sha256")==deriv.get("tokenHash")
                   and bool(issued.get("payload_sha256")) and issued.get("payload_sha256")==deriv.get("decisionHash")
                   and dec["status"].get("decision")=="allow"
                   and b.get("decisionVersion")==1 and b.get("decisionID")==ns+"/"+resource
                   and b.get("imageDigest")==IMAGE and b.get("nodeIdentity")==node==st.get("appliedNodeName"))
        signed_hashes=(bool(report["decision_hash"]) and bool(report["policy_hash"]) and
                       report["decision_hash"]==deriv.get("decisionHash") and
                       report["policy_hash"]==deriv.get("policyHash"))
        agent=report["agent_digest_verified"] and report["agent_image_digest"]==AGENT
        groups={str(x) for x in st.get("appliedCgroupIDs",[])}
        active=ready(pol)
        result[name]=dict(attempt=req["id"],phase=req["phase"],kind=req["kind"],side=side,
            name=name,namespace=ns,uid=uid,node=node,boot=scopes["boot"],container=selected,
            cid=c["containerID"],image_id=c["imageID"],restarts=c["restartCount"],
            main_cid=current["workload"]["containerID"],main_restarts=current["workload"]["restartCount"],
            parent_id=local["parent_id"],leaf_id=local["leaf_id"],observed_ns=local["at_ns"],
            policy_name=resource,policy_uid=m["uid"],generation=g,decision_uid=dec["metadata"]["uid"],token_sha256=issued["sha256"],
            mode=s.get("enforcementMode"),evidence_mode=report["mode"],active=active,refs=refs,
            placement=placement,signed_hashes=signed_hashes,agent=agent,signature=report["signature"],
            report_uid=report["report_uid"],report_rv=report["resource_version"],sequence=report["sequence"],
            report_digest=report["payload_digest"],report_identity=report["identity_match"],
            report_generation=report["generation_match"],reported_group=report["cgroup_id"],
            report_leaf=str(local["leaf_id"])==str(report["cgroup_id"]),
            report_parent=str(local["parent_id"])==str(report["cgroup_id"]),
            applied_leaf=str(local["leaf_id"]) in groups,applied_parent=str(local["parent_id"]) in groups,
            authorization=report["authorization_state"],conformance=report["conformance"],
            linked=bool(placement and refs and active and report["valid"] and signed_hashes and agent))
    for k in ("uid","cid","leaf_id","policy_uid","decision_uid","report_uid"):
        need(len({p[k] for p in result.values()})==len(check_names),"duplicate "+k)
    return result


def pair(req,x,y):
    changed=[x[k]!=y[k] for k in ("uid","node","cid")]
    changed+=[(x["boot"],x["leaf_id"])!=(y["boot"],y["leaf_id"]),x["policy_uid"]!=y["policy_uid"]]
    kind=req["kind"]
    replace=kind in ("same","move")
    stable=kind=="extra"
    lifecycle=(changed==[replace,kind=="move",True,True,replace] and
               (x["decision_uid"]!=y["decision_uid"])==replace and (x["token_sha256"]!=y["token_sha256"])==replace and
               (x["main_cid"]==y["main_cid"])==stable and x["main_restarts"]==0 and
               y["main_restarts"]==int(kind=="restart") and (replace or x["parent_id"]==y["parent_id"]))
    new_report=x["report_digest"]!=y["report_digest"] and (replace or y["sequence"]>x["sequence"])
    return dict(attempt=req["id"],phase=req["phase"],kind=kind,rep=int(x["name"][-2:]),name=x["name"],
                uid_changed=changed[0],node_changed=changed[1],container_changed=changed[2],
                cgroup_changed=changed[3],policy_changed=changed[4],lifecycle=lifecycle,
                signed_pair=x["signature"] and y["signature"],new_report=new_report,
                linked_pair=x["linked"] and y["linked"] and new_report,
                both_applied_leaf=x["applied_leaf"] and y["applied_leaf"],
                first_uid=x["uid"],second_uid=y["uid"])


def load(path):
    if path.suffix==".gz":
        return json.loads(gzip.decompress(path.read_bytes()))
    return json.loads(path.read_bytes())


def replay(folder):
    req=load(folder/"plan.json")
    need(req==request(req["kind"],req["phase"],folder.name),"roster mismatch")
    hosts=load(folder.parent.parent/"hosts.json")
    a,b=[stage(req,load(folder/(side+".json.gz")),side,hosts) for side in ("first","second")]
    return [pair(req,a[n],b[n]) for n in req["names"]], [*a.values(),*b.values()]


def review_move_observation(folder):
    """Record a descriptive follow-up to the frozen, failed A-to-B pilot.

    No cluster commands or changes to a policy or to the original pilot result.
    """
    info=load(folder/"result.json")
    need(folder.name==info["id"]=="5538abbf46cf" and info["phase"]=="pilot" and
         info["kind"]=="move" and info["status"]=="held" and
         info["reason"]=="ValueError pilot linkage","expected failed pilot")
    need(load(folder/"cleanup.json")["cleared"] and load(folder/"retired.json")["clean"],"retirement")
    pairs,states=replay(folder)
    need(pairs==load(folder/"pairs.json") and len(pairs)==1 and len(states)==2,"paired observation")
    pair=pairs[0]
    need(pair["lifecycle"] and pair["signed_pair"] and pair["new_report"] and not pair["linked_pair"],
         "pilot result or identity changed")
    need(all(s["report_identity"] and s["report_generation"] and s["agent"] and s["refs"] and
             s["signature"] for s in states),"report or worker identity")
    need([s["node"] for s in states]==[A,B],"pilot nodes")
    for label in ("before","during","after"):
        anchors=load(folder/"clocks"/(label+"-anchors.json"))
        need(set(anchors)=={A,B} and all("width_ns" in a for a in anchors.values()),"dual worker clocks")
    return dict(pilot=folder.name,primary_linkage_pass=False,measurement_records_complete=True,
                scope="descriptive-only",primary_result_sha256=digest((folder/"result.json").read_bytes()),
                nodes=[s["node"] for s in states],links=[s["linked"] for s in states])
