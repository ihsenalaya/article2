"""External negative-only relay. Commands require the predeclared sequence and signed acknowledgements."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import e10_channel as ch
import e10_workload as w
import witness_stimulus as witness

class NegativeChannel(ch.ControllerChannel):
    def __init__(self,*args):
        super().__init__(*args)
        self.variant=self.plan["variant"]
        w.insist(self.variant in ("violation","revoke") and
                 self.rows==[dict(lot=i,arm="guard") for i in range(1,5)],"bad negative schedule")
        self.sealed=self.fenced=self.stimulated=False
        if self.variant=="violation":
            witness.witness_target(self.plan,self.rows)

    def ack(self,command,event):
        result=self._invoke(command)
        w.insist(result["event"]==event,"wrong stimulus response")
        self.tip=w.sha([self.tip,result])
        return result

    def seal(self):
        w.insist(self.position==3 and self.pending is None and not self.refused and not self.sealed,
                 "three complete grants required")
        row=self.ack(dict(op="seal"),"sealed")
        w.insist(row["grants"]==3 and row["variant"]==self.variant,"wrong variant")
        self.sealed=True
        self.failed=False
        return row

    def after_fence(self,numerical_result):
        """Call only after positive A11 result validation and native result-boundary capture."""
        w.insist(self.sealed and not self.fenced and self.sentinel==w.sha(numerical_result),"bad checkpoint")
        row=self._invoke()
        w.insist(row==dict(event="negative-ready",variant=self.variant,chain=self.tip),"wrong continuation")
        self.fenced=True
        self.failed=False
        return row

    def witness(self):
        w.insist(self.fenced and not self.stimulated and self.variant=="violation","unexpected witness")
        row=self.ack(dict(op="witness"),"witness")
        w.insist(row["target"]==self.plan["witness"] and row["after"]==3 and
                 row["begin_ns"]<=row["connect_end_ns"]<=row["end_ns"],"bad witness marker")
        self.stimulated=True
        self.failed=False
        return row

    def withdrawal(self,deleted_uid,external_readback):
        """Only after independently logged API deletion, confirmation and gate.confirm_withdrawal()."""
        w.insist(self.fenced and not self.stimulated and self.variant=="revoke" and
                 deleted_uid==self.plan["decision_uid"],"unexpected withdrawal")
        w.insist(external_readback["uid"]==deleted_uid and external_readback["absent"] is True and
                 external_readback["resourceVersion"] and
                 0<external_readback["request_ns"]<=external_readback["confirmed_ns"],"incomplete withdrawal")
        cmd=dict(op="withdrawn",uid=deleted_uid,evidence_sha256=w.sha(external_readback))
        row=self.ack(cmd,"withdrawn")
        w.insist(row["uid"]==deleted_uid and row["evidence_sha256"]==cmd["evidence_sha256"],
                 "wrong withdrawal identity")
        self.stimulated=True
        self.failed=False
        return row

    def recipient_proof(self,request_bytes):
        q=w.readwire(request_bytes)
        w.insist(q["sequence"]==self.position+1 and (self.position<3 or self.stimulated),"unready recipient")
        return super().recipient_proof(request_bytes)

    def deliver(self,q,reply,box):
        if self.position<3:
            return super().deliver(q,reply,box)
        w.insist(self.stimulated and self.position==3 and self.pending==w.sha(q)==reply["id"] and
                 set(reply)==({"id","verdict","delivered","wrapped"} if reply["delivered"] else
                              {"id","verdict","delivered"}),"unbound broker response")
        public={k:reply[k] for k in ("id","verdict","delivered")}
        row=self.ack(dict(op="verdict",request=q,broker=public,broker_sha256=w.sha(reply)),"denial-receipt")
        w.insist(row["id"]==self.pending and row["lot"]==row["sequence"]==4 and row["arm"]=="guard" and
                 row["broker_delivered"] is reply["delivered"] and row["broker_sha256"]==w.sha(reply) and
                 row["verdict"]==reply["verdict"] and row["payload_received"] is False and
                 row["decrypted"] is False and row["outputs"]==[], "bad rejection acknowledgement")
        self.refused=not reply["delivered"]
        self.position=4
        self.pending=None
        self.failed=False
        return row

    def close(self):
        w.insist(self.position==4 and self.stimulated,"missing fourth response")
        return super().close()

def classification(variant,row):
    """Receipt-only outcome. Kernel and witness corroboration are still required externally."""
    v=row["verdict"]
    if row["broker_delivered"]:
        return "unexpected_grant"
    if row["decrypted"] or row["payload_received"] or row["outputs"]:
        return "unexpected_payload"
    if not v["valid"] or not v["signature_verified"]:
        return "invalid_native_report"
    if variant=="violation":
        if (v["reason"]=="T.violation" and v["authorized_and_compliant"] is False and
                v["same_request_without_T_would_pass"] is True):
            return "T.violation"
    elif variant=="revoke" and v["reason"]=="D.revoked" and v["same_request_without_T_would_pass"] is False:
        return "D.revoked"
    return "different_reason"
