import re, stat, os, time
if __name__=="status_reader":
    from e10_workload import insist,readwire,un64,sha,INBOX
"""Read-only, authenticated status records for the fourth decision of a revoked session.
This file is part of the measured adapter. No model inputs, keys or output records.
"""
STATUS_MAX = 4096
def status_record(frame,ctx,index):
    # Both sides check a fixed command vocabulary. The guest subsequently
    # verifies the Ed25519 signature, context, sequence and issuance time.
    insist(isinstance(frame,bytes) and 0<len(frame)<=STATUS_MAX and b"\n" not in frame,"status extent")
    envelope=readwire(frame)
    insist(set(envelope)=={"body","signature"} and len(un64(envelope["signature"]))==64,"invalid envelope")
    body=envelope["body"]
    insist(set(body)=={"context","index","issued","data"} and
           body["context"]==ctx and body["index"]==index and type(body["issued"]) is int,"status mismatch")
    data=body["data"]
    allowed={9:("withdrawn",{"op","uid","evidence_sha256"}),10:("prove",{"op","request"}),
             11:("verdict",{"op","request","broker","broker_sha256"}),12:("close",{"op"})}
    insist(type(index) is int and index in allowed,"unplanned sequence")
    op,fields=allowed[index]
    insist(set(data)==fields and data["op"]==op,"unexpected control payload")
    if index==9:
        insist(re.fullmatch(r"[a-f0-9-]{36}",data["uid"]) and re.fullmatch(r"[a-f0-9]{64}",data["evidence_sha256"]),"foreign acknowledgement")
    if index in (10,11):
        q=data["request"]
        insist(set(q)=={"session","sequence","lot","nonce","arm","box_digest"} and
               q["sequence"]==q["lot"]==4 and q["arm"]=="guard" and
               re.fullmatch("[a-zA-Z0-9-]{1,96}",q["session"]) and
               all(re.fullmatch("[0-9a-f]{64}",q[k]) for k in ("nonce","box_digest")),"invalid fourth challenge")
    if index==11:
        b=data["broker"]
        insist(set(b)=={"id","delivered","verdict"} and type(b["delivered"]) is bool and
               b["id"]==sha(q) and re.fullmatch("[a-f0-9]{64}",data["broker_sha256"]),"no payload allowed")
        v=b["verdict"]
        insist(set(v)=={"reason","valid","authorized_and_compliant","signature_verified",
                        "same_request_without_T_would_pass","report_sequence","failed"} and
               all(type(v[k]) is bool for k in ("valid","authorized_and_compliant","signature_verified",
                        "same_request_without_T_would_pass")) and type(v["report_sequence"]) is int and
               type(v["failed"]) is list and all(re.fullmatch(r"[a-zA-Z0-9._-]{1,90}",t) for t in [v["reason"],*v["failed"]]),"bad verdict fields")
    return frame

def status_open(user):
    insist(user.variant=="revoke" and user.sealed and user.position==3 and user.pending is None and
           user.classify_one is None and not user.finalized,"wrong control boundary")
    name=INBOX/("e10-"+user.ctx+"-status")
    insist(re.fullmatch("[a-f0-9]{64}",user.ctx) and name.resolve()==name and os.statvfs(name).f_flag & os.ST_RDONLY,
           "expected read-only inbox")
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    stream=os.fdopen(fd,"rb",buffering=0)
    try:
        meta=os.fstat(fd)
        insist(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and meta.st_uid==0 and
               meta.st_mode&0o777==0o444 and meta.st_size==0,"untrusted status stream")
    except Exception:
        stream.close()
        raise
    return stream

def status_next(stream,user,until,interrupted):
    insist(9<=user.index<=12,"only post-fence control records")
    buf=bytearray()
    while len(buf)<=STATUS_MAX:
        user.timely()
        insist(not interrupted() and time.monotonic()<until,"status deadline")
        more=stream.read(STATUS_MAX+1-len(buf))
        if not more:
            time.sleep(.025)
            continue
        buf.extend(more)
        if b"\n" in more:
            insist(buf.endswith(b"\n") and buf.count(b"\n")==1,"coalesced or trailing frame")
            return status_record(bytes(buf[:-1]),user.ctx,user.index)
    raise ValueError("oversized control record")
def revoke_status(until,interrupted,user,output):
    with status_open(user) as stream:
        output(user.finalized_frame())
        while not user.closed:
            output(user.step(status_next(stream,user,until,interrupted)))
        insist(user.index==13 and stream.read(1)==b"","unconsumed status")
