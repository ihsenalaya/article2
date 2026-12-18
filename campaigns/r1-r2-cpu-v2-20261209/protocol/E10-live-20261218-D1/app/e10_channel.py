"""External relay. The controller supplies an atomic writer and a private log reader.
No Kubernetes, SSH or Azure credentials are used by this module.
"""
import json
import time
from cryptography.hazmat.primitives import hashes
if __package__:
    from . import e10_workload as w
else:
    import e10_workload as w

def extract(logs, index):
    """Scan raw private kubectl logs; never accept conflicting or duplicated lines."""
    found = []
    for line in logs.splitlines():
        if line.startswith(b"E10 "):
            data = line[4:]
            if json.loads(data)["body"]["index"] == index:
                found.append(data)
    if not found:
        return None
    w.insist(len(found) == 1, "duplicate response")
    return found[0]

class ControllerChannel:
    """One instance per Pod. Calls must be serialized by the admission owner.

    send(name, data) exclusively publishes a single canonical signed command.
    recv(index) waits for the indexed response and returns bytes after 'E10 '.
    The host permit-renewal and safety loops must remain live during waits.
    """
    def __init__(self, expected, signing_key, send, recv):
        self.expected = w.readwire(w.wire(expected))
        self.ctx = w.sha(expected)
        self.plan = self.expected["e10"]
        self.rows = w.plan_entries(self.plan)
        self.public = w.verify_key(self.plan)
        self.signing_key, self.send, self.recv = signing_key, send, recv
        self.index = self.position = 0
        self.tip = w.sha([])
        self.pending = self.sentinel = None
        self.closed = self.failed = self.refused = False
        self.nonces = set()

    def _invoke(self, data=None):
        w.insist(not self.closed and not self.failed and time.time() < self.plan["deadline"], "relay closed")
        self.failed = True
        digest = None
        if data is not None:
            w.insist(self.index > 0, "missing ready")
            body = dict(context=self.ctx, index=self.index, issued=int(time.time()), data=data)
            digest = w.sha(body)
            frame = w.wire(dict(body=body, signature=w.b64(self.signing_key.sign(w.COMMAND + w.wire(body)))))
            w.insist(len(frame) <= w.LIMIT, "command size")
            self.send(w.file_name(self.ctx, self.index), frame)
        raw = self.recv(self.index)
        w.insist(type(raw) is bytes and 0 < len(raw) <= 14000 and time.time() < self.plan["deadline"], "response lost")
        result = w.decode_response(raw, self.public, self.ctx, self.index, digest)
        self.index += 1
        return result

    def ready(self):
        w.insist(self.index == 0, "duplicate ready")
        result = self._invoke()
        w.insist(result["event"] == "ready" and result["slots"] == len(self.rows) and
                 w.re.fullmatch(r"[a-f0-9]{64}", result["sentinel"]), "not ready")
        self.sentinel = result["sentinel"]
        self.failed = False
        return result

    def recipient_proof(self, request_bytes):
        q = w.readwire(request_bytes)
        w.insist(self.pending is None and not self.refused and self.position < len(self.rows), "unexpected challenge")
        w.challenge(q, self.expected, self.rows[self.position])
        w.insist(q["nonce"] not in self.nonces, "spent challenge")
        self.nonces.add(q["nonce"])
        result = self._invoke(dict(op="prove", request=q))
        w.insist(result["event"] == "proof" and result["id"] == w.sha(q), "wrong proof")
        self.public.verify(w.un64(result["pop"]), request_bytes, w.pss(), hashes.SHA256())
        self.pending = result["id"]
        self.failed = False
        return result["pop"]

    def deliver(self, q, reply, box):
        w.insist(w.sha(q) == self.pending == reply["id"] and
                 (reply["delivered"] is False or w.sha(box) == q["box_digest"]), "wrong delivery")
        result = self._invoke(dict(op="deliver", request=q, reply=reply, box=box if reply["delivered"] else None))
        v = reply["verdict"]
        w.insist(result["event"] == "batch" and result["id"] == self.pending and
                 all(result[k] == q[k] for k in ("arm", "sequence", "lot")) and
                 all(result[k] == v[k] for k in ("reason", "valid", "authorized_and_compliant")) and
                 result["delivered"] is result["decrypted"] is reply["delivered"] and
                 result["begin_ns"] <= result["end_ns"], "wrong receipt")
        if reply["delivered"]:
            w.insist([item["id"] for item in result["outputs"]] == box["aad"]["ids"] and
                     len(result["outputs"]) == 10 and
                     result["begin_ns"] <= result["unwrap_start_ns"] <= result["decrypt_end_ns"] <= result["end_ns"],
                     "missing outputs or clock inversion")
        else:
            w.insist(result["outputs"] == [] and "unwrap_start_ns" not in result, "unexpected decryption")
            self.refused = True
        self.pending = None
        self.tip = w.sha([self.tip, result])
        self.position += 1
        self.failed = False
        return result

    def close(self):
        w.insist(self.pending is None and (self.position == len(self.rows) or self.refused), "open slot")
        result = self._invoke(dict(op="close"))
        w.insist(result == dict(event="closed", processed=self.position, chain=self.tip, refused=self.refused),
                 "inconsistent final receipt")
        self.closed = True
        self.failed = False
        return result

    def confirm_result(self, result):
        w.insist(self.closed and self.sentinel == w.sha(result), "final result drift")
