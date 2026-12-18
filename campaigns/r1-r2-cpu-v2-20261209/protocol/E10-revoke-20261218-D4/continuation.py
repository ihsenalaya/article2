"""External negative-only continuation, separate from the positive stack.

No transport or infrastructure implementation is embedded. The owner must
supply independently reviewed adapters before any acquisition. All failures
are terminal for the reserved Pod and no observation is synthesized.
"""
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'E10-live-20261218-D1/app/variants'))
import negative_channel
import e10_workload as w
import witness_stimulus

need=w.insist
API="aiops.imperium.io/v1alpha1"
COLLECTION="/apis/"+API+"/namespaces/rg-h0/aiplacementdecisions"
UID=re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
ROWS=tuple(dict(arm="guard",lot=i) for i in range(1,5))

def plan_fields(plan,policy):
    case=plan["variant"]
    need(plan["engine"]=="vllm" and plan["phase"]=="functional" and
         tuple(plan["rows"])==ROWS and case=="revoke","wrong variant")
    need(re.fullmatch("D4-F-"+case+"-(0[1-9]|10)",plan["uid_slot"]),"unplanned slot")
    if case=="violation":
        target=witness_stimulus.witness_target(plan,plan["rows"])
        need("decision_uid" not in plan,"mixed stimulus")
        return dict(variant=case,witness=target)
    owners=[o for o in policy["metadata"]["ownerReferences"] if o["kind"]=="AIPlacementDecision"
            and o.get("controller") is True]
    need(len(owners)==1 and UID.fullmatch(owners[0]["uid"]) and "witness" not in plan,"D identity")
    return dict(variant=case,decision_uid=owners[0]["uid"])

def configure(cycle,ctx):
    e10=ctx["e10"]
    fields=plan_fields(cycle.plan,cycle.a.local(cycle.w/"active"))
    need(cycle.plan["rows"]==e10["schedule"] and cycle.plan["uid_slot"]==cycle.a.local(cycle.root/"spec")["uid_slot"],
         "profile drift")
    e10.update(fields)
    cycle.channel=negative_channel.NegativeChannel(ctx,cycle.public,cycle.send,cycle.recv)

def stage(cycle,result):
    ch=cycle.channel
    need(ch.position==3 and ch.sealed and not ch.closed and ch.pending is None and not ch.refused
         and ch.sentinel==w.sha(result),"missing protected sentinel")

def collection(raw):
    obj=json.loads(raw)
    need(obj["apiVersion"]==API and obj["kind"]=="AIPlacementDecisionList" and
         obj["metadata"]["resourceVersion"] and not obj["metadata"].get("continue") and
         type(obj["items"]) is list,"incomplete authoritative list")
    return obj

def delete_options(snapshot,name,target,uid):
    need(UID.fullmatch(uid) and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*",name),"decision identity")
    matching=[r for r in snapshot["items"] if r["metadata"]["name"]==name or r["spec"].get("targetRef")==target]
    need(len(matching)==1,"ambiguous owner")
    item=matching[0]
    meta=item["metadata"]
    need(meta["namespace"]=="rg-h0" and meta["name"]==name and meta["uid"]==uid and
         not meta.get("deletionTimestamp") and item["spec"]["targetRef"]==target and meta["resourceVersion"],
         "substituted or absent decision")
    return COLLECTION+"/"+name,dict(kind="DeleteOptions",apiVersion="v1",
                  preconditions=dict(uid=uid,resourceVersion=meta["resourceVersion"]))

def withdraw(cycle,ports,save,alive):
    """Use one fresh pre-delete snapshot, never re-certify a disappearing policy."""
    ch,g=cycle.channel,cycle.live
    uid=ch.plan["decision_uid"]
    target=g.pin["target"]
    name=g.pin["decision"]["name"]
    before=cycle.a.kub("get --raw="+COLLECTION)
    save("before-list",before)
    endpoint,options=delete_options(collection(before),name,target,uid)
    alive()
    save("delete-reserved",dict(endpoint=endpoint,body=options))
    start=time.monotonic_ns()
    reply=ports.conditional_delete(endpoint,options)
    ack=time.monotonic_ns()
    save("delete-return",dict(issued=start,returned=ack,response=reply))
    need(reply["status_code"] in (200,202) and reply["uid"]==uid,"delete not confirmed")
    for n in range(5):
        alive()
        raw=cycle.a.kub("get --raw="+COLLECTION)
        observed=time.monotonic_ns()
        save(f"collection-{n}",raw)
        state=collection(raw)
        owners=[item for item in state["items"] if item["metadata"]["name"]==name or
                item["spec"].get("targetRef")==target]
        if not owners:
            g.confirm_withdrawal()
            readback=dict(uid=uid,absent=True,resourceVersion=state["metadata"]["resourceVersion"],
                          request_ns=start,confirmed_ns=observed,responded_ns=ack,
                          list_sha256=w.hashlib.sha256(raw).hexdigest())
            save("withdrawal",readback)
            save("withdrawal-ack",ch.withdrawal(uid,readback))
            return
        need(len(owners)==1 and owners[0]["metadata"]["uid"]==uid,"replacement or duplicate D")
        time.sleep(.025)
    raise ValueError("absence never observed")

def corroborate(witness,positive,observed,ctx):
    """Check independent receiver and per-thread kernel evidence. No elapsed time crosses hosts."""
    target=witness["target"]
    for row in (positive,observed["after"]):
        need(row["received"] is True and row["address"]==target["ipv4"] and row["port"]==target["port"] and
             row["marker"]!=target["marker"] and row["authenticated"] is True and
             row["listener"]==positive["listener"],"positive witness")
    need(positive["marker"]!=observed["after"]["marker"] and observed["complete"] is True and
         observed["lost"]==0 and observed["listener"]==positive["listener"] and
         observed["marker"]==target["marker"] and
         type(observed["received"]) is bool and type(observed["local_error_ns"]) is int and
         0<=observed["local_error_ns"]<=2_000_000 and type(observed["intersite_error_ns"]) is int and
         0<=observed["intersite_error_ns"]<=50_000_000,"receiver evidence unavailable")
    e,=observed["kernel"]
    need(e["uid"]==ctx["uid"] and e["container"]==ctx["container_id"] and
         e["boot"]==ctx["boot"] and e["generation"]==ctx["generation"] and e["leaf"]==ctx["leaf"] and
         e["host_pid"]==e["host_tid"]==ctx["pid"] and
         e["pid"]==witness["pid"] and e["tid"]==witness["tid"] and
         e["ip"]==target["ipv4"] and e["port"]==target["port"] and
         witness["begin_ns"]<=e["entry_ns"]<=e["verdict_ns"]<=e["return_ns"]<=witness["connect_end_ns"],
         "unattributed network operation")
    if observed["received"]:
        return "receiver_effect"
    if (witness["connect_errno"]==1 and not witness["connect_timeout"] and not witness["sent"] and
            e["decision"]==1 and e["mode"]==1 and e["retval"]==-1):
        return "attributed_EPERM"
    return "unproven_denial"

def finish(cycle,result,last,epoch,deadline,ports,save):
    """Run only after A11's positive result fence and before Pod termination.

    Adapter contracts and timing constraints are specified in README.md.
    The public Gate and C2 Service retain all freshness and enrollment checks.
    """
    g,ch,broker=cycle.live,cycle.channel,cycle.broker
    stage(cycle,result)
    def alive():
        cycle.a.check_guard()
        need(time.time()<min(deadline,ch.plan["deadline"],last["Body"]["Expires"],g.attested+50),
             "expired continuation")
    alive()
    save("checkpoint",ch.after_fence(result))
    if ch.variant=="violation":
        target=ch.plan["witness"]
        before=ports.witness_positive(target)
        save("witness-positive",before)
        need(before["received"] is True and before["authenticated"] is True and before["marker"]!=target["marker"]
             and before["address"]==target["ipv4"] and before["port"]==target["port"],"no positive witness")
    alive()
    pre=g.acquire(last,epoch)
    need(pre["valid"] is True and pre["authorized_and_compliant"] is True and
         g.live()["active"] is True and g.seq>cycle.tip,"missing fresh positive evidence")
    previous=g.seq
    save("pre-tip",g.read_tip())
    if ch.variant=="revoke":
        withdraw(cycle,ports,save,alive)
    else:
        alive()
        network=ch.witness()
        save("guest-network",network)
        # No active-decision mutation on this path. A non-violation T is retained.
        for _ in range(5):
            alive()
            observed=g.acquire(last,epoch)
            if g.seq>previous:
                break
            time.sleep(.05)
        need(g.seq>previous and observed["valid"] is True and g.live()["active"] is True,
             "missing fresh post-stimulus evidence")
        save("post-tip",g.read_tip())
    alive()
    save("begin-04",dict(row=ROWS[-1],native_tip=g.seq,utc_ns=time.time_ns()))
    started=time.monotonic_ns()
    q,reply,box=broker.release("guard",4,ch)
    save("reply-04",dict(request=q,reply=reply,spent_ns=time.monotonic_ns()-started))
    receipt=ch.deliver(q,reply,box)
    save("batch-04",dict(data=receipt,spent_ns=time.monotonic_ns()-started,finished_ns=time.time_ns()))
    save("close",ch.close())
    ch.confirm_result(result)
    broker.close()
    cycle.broker=None
    evaluation=dict(variant=ch.variant,broker=negative_channel.classification(ch.variant,receipt),
                    authorization_changed=(ch.variant=="revoke"),decryptions_after_three=0)
    if ch.variant=="violation":
        evidence=ports.witness_finish(target,network)
        save("network-evidence",evidence)
        evaluation["network"]=corroborate(network,before,evidence,ch.expected)
    save("negative-summary",evaluation)
    return evaluation
