"""Independent completion review of a closed negative transaction.

This does not validate the substrate, retire the Pod, attest a GPU, issue a
challenge, or provide approval for the next trial. Run the existing independent
retirement and signature verification separately on the immutable sources.
"""
import hashlib
import json
from pathlib import Path
import continuation as c

def slots(design,witnesses):
    """Select existing, fresh functional identities; do not extend a prior series."""
    cases=[row for row in design["slots"] if row["phase"]=="functional" and
           row["case"] in ("violation","revoke")]
    c.need(len(cases)==len({r["slot"] for r in cases})==20 and
           sorted(r["rep"] for r in cases if r["case"]=="violation")==list(range(1,11)) and
           sorted(r["rep"] for r in cases if r["case"]=="revoke")==list(range(1,11)),
           "incomplete negative schedule")
    expected={r["slot"] for r in cases if r["case"]=="violation"}
    c.need(set(witnesses)==expected and len({w["marker"] for w in witnesses.values()})==10,
           "unique independent witnesses required")
    result=[]
    for row in cases:
        slot=row["slot"]
        case=row["case"]
        c.need(slot==f"D1-F-{case}-{row['rep']:02d}","wrong negative identity")
        plan=dict(uid_slot=slot,phase="functional",variant=case,rows=[dict(r) for r in c.ROWS],engine="vllm")
        if case=="violation":
            plan["witness"]=dict(witnesses[slot])
            c.witness_stimulus.witness_target(plan,plan["rows"])
        result.append(plan)
    return result

def receipts(root,expected_context_sha256,verifier_public):
    """Authenticate all 13 response lines and all 11 host commands using external pins."""
    root=Path(root)
    ctx=json.loads((root/"expected").read_bytes())
    digest=c.w.sha(ctx)
    c.need(digest==expected_context_sha256 and (root/"verifier-pub").read_bytes()==verifier_public,
           "independently pinned context or verifier changed")
    sender=c.w.ed25519.Ed25519PublicKey.from_public_bytes(verifier_public)
    recipient=c.w.verify_key(ctx["e10"])
    commands={1:"prove",2:"deliver",3:"prove",4:"deliver",5:"prove",6:"deliver",7:"seal",
              9:"witness" if ctx["e10"]["variant"]=="violation" else "withdrawn",10:"prove",11:"verdict",12:"close"}
    c.need({p.name for p in root.glob("tx-*")}=={"tx-"+c.w.file_name(digest,i) for i in commands} and
           {p.name for p in root.glob("rx-*")}=={f"rx-{i:04d}" for i in range(13)}, "missing or extra signed frames")
    objects={0:"ready",2:"batch-01",4:"batch-02",6:"batch-03",7:"seal",8:"checkpoint",
             9:"guest-network" if commands[9]=="witness" else "withdrawal-ack",11:"batch-04",12:"close"}
    pending=None
    seen=set()
    for i in range(13):
        request_id=None
        if i in commands:
            frame=c.w.readwire((root/("tx-"+c.w.file_name(digest,i))).read_bytes())
            cmd=frame["body"]
            sender.verify(c.w.un64(frame["signature"]),c.w.COMMAND+c.w.wire(cmd))
            data=cmd["data"]
            c.need(cmd["context"]==digest and cmd["index"]==i and data["op"]==commands[i] and
                   cmd["issued"]<ctx["e10"]["deadline"],"wrong signed command")
            request_id=c.w.sha(cmd)
        result=c.w.decode_response((root/f"rx-{i:04d}").read_bytes(),recipient,digest,i,request_id)
        if i in objects:
            saved=json.loads((root/objects[i]).read_bytes())
            if objects[i].startswith("batch-"):
                saved=saved["data"]
            c.need(c.w.wire(result)==c.w.wire(saved),"receipt substitution")
        if i in (1,3,5,10):
            q=data["request"]
            c.w.challenge(q,ctx,c.ROWS[len(seen)])
            c.need(q["sequence"]==len(seen)+1 and q["nonce"] not in seen and
                   result["event"]=="proof" and result["id"]==c.w.sha(q),"wrong possession proof")
            recipient.verify(c.w.un64(result["pop"]),c.w.wire(q),c.w.pss(),c.w.hashes.SHA256())
            pending=q
            seen.add(q["nonce"])
        if i in (2,4,6,11):
            c.need(data["request"]==pending and result["id"]==c.w.sha(pending),"wrong pending delivery")
            if i==11:
                c.need(set(data)=={"op","request","broker","broker_sha256"} and
                       set(data["broker"])=={"delivered","id","verdict"} and
                       data["broker_sha256"]==result["broker_sha256"],"unexpected negative payload")
            else:
                reply=data["reply"]
                c.need(reply["id"]==result["id"] and reply["delivered"] is True and "wrapped" in reply and
                       reply["verdict"]["signature_verified"] is True and reply["verdict"]["reason"]=="grant" and
                       c.w.sha(data["box"])==pending["box_digest"] and
                       data["box"]["aad"]["ids"]==[o["id"] for o in result["outputs"]],"wrong positive delivery")
            pending=None

def review(root,*,expected_context_sha256,verifier_public):
    receipts(root,expected_context_sha256,verifier_public)
    root=Path(root)
    load=lambda f:json.loads((root/f).read_bytes())
    plan,ctx=load("spec"),load("expected")
    c.need(plan["variant"]==ctx["e10"]["variant"] and plan["rows"]==ctx["e10"]["schedule"]==list(c.ROWS),
           "wrong signed slot")
    variant=plan["variant"]
    items=[load(f"batch-{n:02d}")["data"] for n in range(1,5)]
    c.need(sorted(f.name for f in root.glob("batch-*"))==[f"batch-{n:02d}" for n in range(1,5)],
           "unexpected batch inventory")
    identifiers=set()
    tip=c.w.sha([])
    for n,item in enumerate(items[:3],1):
        ids=[r["id"] for r in item["outputs"]]
        c.need(item["sequence"]==item["lot"]==n and item["arm"]=="guard" and
               item["delivered"] is True and item["decrypted"] is True and
               item["valid"] is True and item["authorized_and_compliant"] is True and
               len(ids)==len(set(ids))==10 and not identifiers.intersection(ids),"missing positive response")
        identifiers.update(ids)
        tip=c.w.sha([tip,item])
    seal=load("seal")
    c.need(seal==dict(event="sealed",grants=3,variant=variant),"incomplete seal")
    tip=c.w.sha([tip,seal])
    c.need(load("checkpoint")==dict(event="negative-ready",variant=variant,chain=tip),"bad fence acknowledgment")
    if variant=="violation":
        trigger=load("guest-network")
        score=c.corroborate(trigger,load("witness-positive"),load("network-evidence"),ctx)
        c.need(trigger["target"]==plan["witness"]==ctx["e10"]["witness"],"wrong destination")
    else:
        trigger=load("withdrawal-ack")
        gone=load("withdrawal")
        c.need(variant=="revoke" and trigger["uid"]==gone["uid"]==ctx["e10"]["decision_uid"] and
               gone["absent"] is True and trigger["evidence_sha256"]==c.w.sha(gone) and
               gone["request_ns"]<=gone["responded_ns"]<=gone["confirmed_ns"],"invalid withdrawal receipt")
        score=None
    tip=c.w.sha([tip,trigger])
    row=items[-1]
    packet=load("reply-04")
    q,reply=packet["request"],packet["reply"]
    c.need(row["broker_sha256"]==c.w.sha(reply) and row["id"]==reply["id"]==c.w.sha(q) and
           q["session"]==ctx["session"] and row["lot"]==row["sequence"]==q["sequence"]==q["lot"]==4 and
           row["arm"]==q["arm"]=="guard" and row["verdict"]==reply["verdict"] and
           row["broker_delivered"] is reply["delivered"] and row["decrypted"] is False and
           row["payload_received"] is False and row["outputs"]==[] and
           ("wrapped" in reply)==reply["delivered"],"bad fourth reply")
    decision=c.negative_channel.classification(variant,row)
    closed=load("close")
    c.need(closed==dict(event="closed",processed=4,chain=c.w.sha([tip,row]),refused=not reply["delivered"]),
           "incomplete transcript")
    return dict(case=variant,processed=4,classified_documents=len(identifiers),
                fourth_decrypted=False,broker=decision,network=score,
                retirement_and_platform_review_required=True)
