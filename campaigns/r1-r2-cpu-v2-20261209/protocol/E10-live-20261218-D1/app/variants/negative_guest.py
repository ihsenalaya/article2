"""Separate, measured negative-only guest. Appended verbatim by negative_overlay.py.

This code runs after the third authorized batch and only on a fresh negative Pod.
The GPU result is first observed and the engine is finalized while D is valid.
The same PID and RSA recipient then answer one denial-only challenge. No model
reference is retained by the continuation, which has no encrypted payload input.
"""

def negative_plan(plan, rows):
    variant = plan["variant"]
    insist(variant in ("violation","revoke") and rows == [dict(lot=i,arm="guard") for i in range(1,5)],
           "unexpected negative plan")
    if variant == "violation":
        witness_target(plan, rows)
        insist("decision_uid" not in plan, "mixed negative control")
    else:
        insist("witness" not in plan and re.fullmatch(r"[a-f0-9-]{36}",plan["decision_uid"]),
               "missing deletion identity")
    return variant

class NegativeRecipient(Recipient):
    def __init__(self,*args):
        super().__init__(*args)
        self.variant = negative_plan(self.plan,self.rows)
        self.sealed = self.finalized = self.stimulated = False

    def sign_event(self,body,result):
        self.tip = sha([self.tip,result])
        return self.sign(sha(body),result)

    def signed_body(self,raw):
        self.timely()
        insist(0 < self.index and not self.closed and len(raw)<=LIMIT, "unavailable negative recipient")
        frame = readwire(raw)
        body = frame["body"]
        self.public.verify(un64(frame["signature"]),COMMAND+wire(body))
        insist(set(frame)=={"body","signature"} and set(body)=={"context","index","issued","data"} and
               type(body["index"]) is int and body["index"]==self.index and body["context"]==self.ctx and
               type(body["issued"]) is int and -1<=time.time()-body["issued"]<15,"bad negative command")
        return body

    def finalized_frame(self):
        insist(self.sealed and self.classify_one is None and not self.finalized and not self.closed,
               "wrong finalization state")
        self.finalized=True
        return self.sign(None,dict(event="negative-ready",variant=self.variant,chain=self.tip))

    def step(self,raw):
        body=self.signed_body(raw)
        data=body["data"]
        op=data["op"]
        if self.position<3:
            insist(op in ("prove","deliver") and data["request"]["sequence"]==self.position+1,
                   "first three deliveries required")
            return super().step(raw)
        if self.position==4:
            insist(op=="close","negative continuation ended")
            return super().step(raw)
        insist(self.position==3 and not self.refused,"negative session failed")
        if not self.sealed:
            insist(data=={"op":"seal"} and self.pending is None,"seal after batch three required")
            self.sealed=True
            self.classify_one=None
            return self.sign_event(body,dict(event="sealed",grants=3,variant=self.variant))
        insist(self.finalized and self.classify_one is None,"model retirement pending")
        if not self.stimulated:
            if self.variant=="violation":
                return self.sign_event(body,witness_once(self,data))
            insist(set(data)=={"op","uid","evidence_sha256"} and op=="withdrawn" and
                   data["uid"]==self.plan["decision_uid"] and re.fullmatch(r"[0-9a-f]{64}",data["evidence_sha256"]),
                   "external withdrawal evidence required")
            self.stimulated=True
            return self.sign_event(body,dict(event="withdrawn",uid=data["uid"],evidence_sha256=data["evidence_sha256"]))
        if op=="prove":
            insist(data["request"]["sequence"]==4,"wrong negative sequence")
            return super().step(raw)
        # No ciphertext or wrapped key field is accepted in the negative protocol.
        insist(op=="verdict" and set(data)=={"op","request","broker","broker_sha256"} and
               re.fullmatch("[0-9a-f]{64}",data["broker_sha256"]),"no payload allowed")
        q=data["request"]
        challenge(q,self.expected,self.rows[self.position])
        insist(self.pending==sha(q) and time.monotonic()<self.expires,"unbound verdict")
        broker=data["broker"]
        insist(set(broker)=={"delivered","id","verdict"} and broker["id"]==self.pending and
               type(broker["delivered"]) is bool,"wrong broker verdict")
        v=broker["verdict"]
        insist(set(v)=={"reason","valid","authorized_and_compliant","signature_verified",
                        "same_request_without_T_would_pass","report_sequence","failed"} and
               type(v["failed"]) is list and all(re.fullmatch(r"[a-zA-Z0-9._-]{1,90}",f) for f in v["failed"]) and
               isinstance(v["reason"],str) and type(v["report_sequence"]) is int and
               all(type(v[k]) is bool for k in ("valid","authorized_and_compliant","signature_verified",
                   "same_request_without_T_would_pass")), "missing broker facts")
        if not broker["delivered"]:
            insist(sha(broker)==data["broker_sha256"],"denial commitment")
        result=dict(event="denial-receipt",id=broker["id"],arm=q["arm"],lot=q["lot"],sequence=q["sequence"],
                    broker_delivered=broker["delivered"],broker_sha256=data["broker_sha256"],verdict=v,
                    payload_received=False,decrypted=False,outputs=[],worker_ns=time.monotonic_ns())
        self.position=4
        self.pending=None
        self.refused=not broker["delivered"]
        return self.sign_event(body,result)

    def consume(self,q,reply,box):
        insist(not self.sealed and self.position<3 and self.classify_one is not None,
               "decryption disabled after grant three")
        return super().consume(q,reply,box)

def negative_after_engine(until, interrupted):
    global _negative
    user=_negative
    _negative=None
    def output(frame):
        print("E10 "+frame.decode(),flush=True)
    output(user.finalized_frame())
    while not user.closed:
        user.timely()
        insist(not interrupted() and time.monotonic()<until,"retirement deadline")
        try:
            raw=guest_read(file_name(user.ctx,user.index),LIMIT)
        except FileNotFoundError:
            time.sleep(.025)
            continue
        output(user.step(raw))
