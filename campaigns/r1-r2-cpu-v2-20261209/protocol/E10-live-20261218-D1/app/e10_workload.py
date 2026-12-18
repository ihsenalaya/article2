"""D1 guest. Appended verbatim to the measured H0 model adapter.

The sole private key is generated in confidential-guest tmpfs by the prelaunch
helper, while the actual model process is still blocked at the OCI gate.
Neither the host coordinator nor the KBS needs a copy.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from cryptography.hazmat.primitives import hashes, serialization as serial
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INBOX = Path("/run/rg-session")
LAUNCH = Path("/run/rg-h0/launch")
COMMAND = b"RuntimeGuard/E10/D1/command\0"
RESPONSE = b"RuntimeGuard/E10/D1/response\0"
LIMIT = 2**20

def insist(ok, message):
    if not ok:
        raise ValueError(message)

def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def readwire(raw):
    obj = json.loads(raw)
    insist(wire(obj) == raw, "noncanonical frame")
    return obj

def b64(data):
    return base64.b64encode(data).decode()

def un64(value):
    binary = base64.b64decode(value, validate=True)
    insist(b64(binary) == value, "bad base64")
    return binary

def sha(obj):
    return hashlib.sha256(wire(obj)).hexdigest()

def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)

def oaep(q):
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=wire(q))

def spki(key):
    return b64(key.public_key().public_bytes(serial.Encoding.DER, serial.PublicFormat.SubjectPublicKeyInfo))

def verify_key(plan):
    key = serial.load_der_public_key(un64(plan["recipient"]))
    insist(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072 and
           key.public_numbers().e == 65537, "recipient strength")
    return key

def key_name(session, uid, leaf):
    insist(session and uid and int(leaf) > 0, "missing identity")
    return "recipient-" + sha([session, uid, int(leaf)]) + ".der"

def provision(root, session, uid, leaf, *, discard=False):
    """Call only as root on the guest. The caller must attest the held OCI uid."""
    root = Path(root)
    insist(root == root.resolve(strict=True) == LAUNCH and os.geteuid() == 0 and
           root.stat().st_uid == 0 and not root.stat().st_mode & 0o022 and
           any(row.split()[1:3] == ["/run", "tmpfs"] for row in
               Path("/proc/self/mounts").read_text().splitlines()) and
           root.stat().st_dev == Path("/run").stat().st_dev, "not protected guest tmpfs")
    f = root / key_name(session, uid, leaf)
    if discard:
        insist(not f.is_symlink() and f.stat().st_nlink == 1, "recipient alias")
        f.unlink()
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    fd = os.open(f, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o400)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(key.private_bytes(serial.Encoding.DER, serial.PrivateFormat.PKCS8, serial.NoEncryption()))
    except BaseException:
        f.unlink(missing_ok=True)
        raise
    return spki(key)

def guest_read(name, limit, *, secret=False):
    f = INBOX / name
    insist(f.resolve() == f and os.statvfs(f).f_flag & os.ST_RDONLY, "writable relay")
    with os.fdopen(os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        props = os.fstat(stream.fileno())
        insist(stat.S_ISREG(props.st_mode) and props.st_uid == 0 and props.st_nlink == 1 and
               not props.st_mode & (0o377 if secret else 0o022) and 0 < props.st_size <= limit,
               "untrusted relay file")
        data = stream.read(limit + 1)
        insist(len(data) == props.st_size, "relay changed")
        return data

def plan_entries(plan):
    insist(type(plan["deadline"]) is int and plan["deadline"] > time.time(), "session expired")
    if "schedule" in plan:
        insist(not any(k in plan for k in ("arm", "first", "count")), "ambiguous plan")
        rows = plan["schedule"]
    else:
        start, n = plan["first"], plan["count"]
        insist(type(start) is int and type(n) is int and 1 <= n <= 10, "bad range")
        rows = [{"lot": i, "arm": plan["arm"]} for i in range(start, start + n)]
    insist(type(rows) is list and 1 <= len(rows) <= 1000, "empty or oversized plan")
    for item in rows:
        insist(set(item) == {"lot", "arm"} and type(item["lot"]) is int and 1 <= item["lot"] <= 10
               and item["arm"] in ("guard", "control"), "invalid batch plan")
    return rows

def file_name(ctx, index):
    return "e10-" + ctx + "-" + str(index) + ".json"

def challenge(q, expected, row):
    insist(set(q) == {"session", "sequence", "lot", "nonce", "arm", "box_digest"} and
           q["session"] == expected["session"] and type(q["sequence"]) is int and q["sequence"] > 0 and
           type(q["lot"]) is int and q["lot"] == row["lot"] and q["arm"] == row["arm"] and
           all(re.fullmatch(r"[a-f0-9]{64}", q[k]) for k in ("nonce", "box_digest")),
           "wrong challenge scope")

def decode_response(frame, public, ctx, index, request_id):
    packet = readwire(frame)
    insist(set(packet) == {"body", "signature"}, "bad answer")
    body = packet["body"]
    public.verify(un64(packet["signature"]), RESPONSE + wire(body), pss(), hashes.SHA256())
    insist(body["context"] == ctx and type(body["index"]) is int and body["index"] == index
           and body["command"] == request_id, "stale or foreign response")
    return body["result"]

class Recipient:
    def __init__(self, expected, signer, key, classify_one):
        self.expected, self.ctx, self.public = expected, sha(expected), signer
        self.key, self.classify_one = key, classify_one
        self.plan = expected["e10"]
        self.rows = plan_entries(self.plan)
        verify_key(self.plan)
        insist(spki(key) == self.plan["recipient"], "substituted recipient")
        self.index = self.position = 0
        self.nonces = set()
        self.pending = None
        self.expires = None
        self.closed = self.refused = False
        self.tip = sha([])
        self.deadline = time.monotonic() + (self.plan["deadline"] - time.time())

    def timely(self):
        insist(time.monotonic() < self.deadline and time.time() < self.plan["deadline"], "workload expired")

    def sign(self, cmd, result):
        self.timely()
        body = dict(context=self.ctx, index=self.index, command=cmd, result=result)
        packet = wire(dict(body=body, signature=b64(self.key.sign(RESPONSE + wire(body), pss(), hashes.SHA256()))))
        insist(len(packet) <= 14000, "receipt exceeds CRI record")
        self.index += 1
        return packet

    def ready(self, sentinel):
        insist(self.index == 0, "second ready")
        return self.sign(None, dict(event="ready", sentinel=sha(sentinel), slots=len(self.rows)))

    def step(self, raw):
        self.timely()
        insist(0 < self.index and not self.closed and len(raw) <= LIMIT, "unavailable recipient")
        packet = readwire(raw)
        body = packet["body"]
        self.public.verify(un64(packet["signature"]), COMMAND + wire(body))
        insist(set(packet) == {"body", "signature"} and set(body) == {"context", "index", "issued", "data"}
               and body["context"] == self.ctx and type(body["index"]) is int and body["index"] == self.index
               and type(body["issued"]) is int and -1 <= time.time() - body["issued"] < 15, "invalid command")
        data = body["data"]
        op = data["op"]
        if op == "close":
            insist(set(data) == {"op"} and self.pending is None and
                   (self.position == len(self.rows) or self.refused), "premature close")
            result = dict(event="closed", processed=self.position, chain=self.tip, refused=self.refused)
            self.closed = True
        else:
            insist(not self.refused and self.position < len(self.rows), "end of authorized plan")
            q = data["request"]
            challenge(q, self.expected, self.rows[self.position])
            if op == "prove":
                insist(set(data) == {"op", "request"} and self.pending is None and
                       q["nonce"] not in self.nonces, "spent challenge")
                self.nonces.add(q["nonce"])
                self.pending = sha(q)
                self.expires = time.monotonic() + 15
                result = dict(event="proof", id=self.pending, pop=b64(self.key.sign(wire(q), pss(), hashes.SHA256())))
            else:
                insist(op == "deliver" and set(data) == {"op", "request", "reply", "box"} and
                       self.pending == sha(q) and time.monotonic() < self.expires, "unsolicited or late delivery")
                self.pending = None
                result = self.consume(q, data["reply"], data["box"])
                self.position += 1
                self.tip = sha([self.tip, result])
        return self.sign(sha(body), result)

    def consume(self, q, reply, box):
        t0 = time.monotonic_ns()
        v = reply["verdict"]
        allowed = reply["delivered"]
        insist(reply["id"] == sha(q) and type(allowed) is bool and allowed == ("wrapped" in reply)
               and allowed == (v["reason"] == "grant") and type(v["valid"]) is bool
               and type(v["authorized_and_compliant"]) is bool, "inconsistent broker reply")
        receipt = dict(event="batch", id=reply["id"], lot=q["lot"], arm=q["arm"], reason=v["reason"],
                       sequence=q["sequence"], valid=v["valid"], authorized_and_compliant=v["authorized_and_compliant"],
                       delivered=allowed, decrypted=False, begin_ns=t0, outputs=[])
        if not allowed:
            self.refused = True
            return dict(receipt, end_ns=time.monotonic_ns())
        insist(v["valid"] and v["authorized_and_compliant"] and
               (q["arm"] == "control" or v.get("signature_verified") is True), "invalid grant")
        insist(sha(box) == q["box_digest"] and set(box) == {"aad", "data"} and
               type(box["aad"]["batch"]) is int and box["aad"]["batch"] == q["lot"], "wrong encrypted batch")
        start = time.monotonic_ns()
        key = self.key.decrypt(un64(reply["wrapped"]), oaep(q))
        insist(len(key) == 32, "not AES-256")
        raw = un64(box["data"])
        docs = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], wire(box["aad"])))
        del key
        ids = box["aad"]["ids"]
        insist(len(docs) == len(ids) == len(set(ids)) == 10 and [doc["id"] for doc in docs] == ids and
               all(re.fullmatch(r"[a-f0-9]{64}", i) for i in ids) and
               all(set(doc) == {"id", "text"} and isinstance(doc["text"], str) and doc["text"] for doc in docs),
               "invalid document inventory")
        done = time.monotonic_ns()
        self.timely()
        outputs = self.classify_one(docs, ids)
        insist([row["id"] for row in outputs] == ids, "output order")
        return dict(receipt, decrypted=True, outputs=outputs, unwrap_start_ns=start, decrypt_end_ns=done,
                    end_ns=time.monotonic_ns())

def warm_check(engine):
    """Run H0's numerical and four fixed-token sentinels on this same resident engine."""
    torch = engine.torch
    a = torch.arange(16, device="cuda", dtype=torch.bfloat16).reshape(4,4)
    b = a @ torch.eye(4, dtype=torch.bfloat16, device="cuda")
    torch.cuda.synchronize()
    insist(torch.equal(a,b) and bool(torch.isfinite(b).all()), "CUDA sentinel")
    rows = [h0.tokens(engine.tok,q) for q,_ in h0.PROMPTS]
    insist(rows == h0.fixed_ids(), "prompt drift")
    tokens = [h0.predict(engine.model, torch, engine.params, row)[0] for row in rows]
    labels = [engine.tok.decode(item, skip_special_tokens=True).strip() for item in tokens]
    insist(labels == h0.LABELS and tokens == [[h0.LABEL_IDS[k]] for k in labels], "vLLM sentinel mismatch")
    return dict(engine="vllm", labels=labels, input_ids=rows, token_ids=tokens, gpu=torch.cuda.get_device_name(0),
                cuda=torch.version.cuda, versions=h0.versions(), cuda_sentinel=True, finite=True)

def run_e10(path, public_hex, expected):
    signer = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    name = key_name(expected["session"], expected["uid"], expected["leaf"])
    key = serial.load_der_private_key(guest_read(name,8192, secret=True), password=None)
    def classify_ready(docs, ids):
        def checked(prompt):
            user.timely()
            return model(prompt)
        return classify(docs, ids, checked)
    user = Recipient(expected, signer, key, classify_ready)
    model = Engine(path)
    insist(type(model.model.llm_engine.engine_core).__name__ == "InprocClient", "wrong engine client")
    print("H0 vLLM client verified InprocClient", flush=True)
    sentinel = warm_check(model)
    print("E10 " + user.ready(sentinel).decode(), flush=True)
    while not user.closed:
        user.timely()
        try:
            raw = guest_read(file_name(user.ctx, user.index), LIMIT)
        except FileNotFoundError:
            time.sleep(.025)
            continue
        result = user.step(raw)
        print("E10 " + result.decode(), flush=True)
    return sentinel

if __name__ == "__main__":
    import sys
    insist(len(sys.argv) == 6 and sys.argv[1] in ("--provision", "--discard"), "recipient CLI")
    result = provision(*sys.argv[2:], discard=sys.argv[1] == "--discard")
    if result:
        print(result)
