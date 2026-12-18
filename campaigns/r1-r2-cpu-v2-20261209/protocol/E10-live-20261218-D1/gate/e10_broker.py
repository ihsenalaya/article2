"""External private broker for one D1 attestation and one measured Pod.

The guarded arm retains the C2 native chain, vTPM signer and one-use journal.
The cost-only control uses separate per-lot test keys. It authenticates its
recipient and decision but does not invoke or claim a T signature. No workload
can choose its arm, change the frozen order, or retry a reserved request.
"""
import functools
import importlib.util
import os
import secrets
import shlex
import sqlite3
import threading
import time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if __package__:
    from .live_gate import c2, check, sha, strict, C2
else:
    from live_gate import c2, check, sha, strict, C2

SIGNER = "feed5a817da1fffad57d1c052ffe9556b6ca186287ac08eb508bd8a57b64cc40"
PROFILE = "/run/runtimeguard/e10-signer.json"
SIGNER_NAME = "rg-sign-lot"
canon, digest = c2.canon, c2.digest


def _save(path, obj):
    with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(canon(obj))
        stream.flush()
        os.fsync(stream.fileno())


@functools.lru_cache(maxsize=1)
def _load(cache):
    # assets.corpus verifies the original CSV hash against HCPU's checked-in inputs.
    module = importlib.util.spec_from_file_location("rg_cfpb", C2.parent/"HCPU-R1-20261217/assets.py")
    assets = importlib.util.module_from_spec(module)
    module.loader.exec_module(assets)
    records = assets.corpus(Path(cache))
    docs = [dict(id=r["id"], text=r["text"]) for r in records]
    check(len(docs) == len({d["id"] for d in docs}) == 100, "incomplete CFPB catalog")
    return docs


def catalog(docs):
    boxes, keys = {}, {}
    for lot in range(1, 11):
        group = docs[(lot-1)*10:lot*10]
        aad = dict(batch=lot, ids=[d["id"] for d in group])
        check(len(group) == len(set(aad["ids"])) == 10, "incomplete batch")
        key, iv = AESGCM.generate_key(256), secrets.token_bytes(12)
        encrypted = AESGCM(key).encrypt(iv, canon(group), canon(aad))
        boxes[str(lot)] = dict(aad=aad, data=c2.b64(iv + encrypted))
        keys[str(lot)] = key
    check(len(set(keys.values())) == 10, "repeated test key")
    return boxes, keys


def preflight():
    binary = Path(os.environ["RG_E10_SIGNER"]).read_bytes()
    check(sha(binary) == SIGNER, "unexpected host signer")
    return dict(signer=SIGNER, corpus=digest([r["id"] for r in _load(os.environ["RG_E10_CACHE"])]))


def _binary(c):
    return shlex.quote(str(Path(c.path)/SIGNER_NAME))


def _assert_binary(c):
    return "test \"$(sha256sum "+_binary(c)+" | cut -d' ' -f1)\" = "+SIGNER


def install(c):
    """Call once in the private A11 working directory before Pod creation."""
    c.check_guard()
    inventory = preflight()
    binary = Path(os.environ["RG_E10_SIGNER"]).read_bytes()
    check(sha(binary) == SIGNER, "host signer changed")
    c.transfer(c.path, {SIGNER_NAME: binary}, "e10-sign-transfer")
    c.sh(_assert_binary(c)+"; chmod 0700 "+_binary(c)+"; test ! -e "+PROFILE, timeout=6)
    return inventory


def _schedule(channel):
    rows = channel.rows
    check(0 < len(rows) <= 20, "cycle exceeds the enrolled scope")
    paired = any(row["arm"] == "control" for row in rows)
    if paired:
        check(len(rows) % 2 == 0, "orphan cost request")
        for a, b in zip(rows[::2], rows[1::2]):
            check({a["arm"], b["arm"]} == {"guard", "control"} and a["lot"] == b["lot"],
                  "cost arms must be paired")
    stages = rows[::2] if paired else rows
    first = stages[0]["lot"]
    lots = [item["lot"] for item in stages]
    check(all(type(n) is int and 1 <= n <= 10 for n in lots) and
          len(set(lots)) == len(lots) and
          (paired or lots == list(range(first, first+len(stages)))), "fresh cycle required")
    return first, paired


def _reserve_enrollment(path, en):
    """Keep the boot's H0_SESSION. Never admit one Pod or recipient twice.

    The full context, not the boot label alone, is the signed C2 session.
    All controllers in this reservation share one local, persistent journal.
    """
    ctx = en["session"]
    db = sqlite3.connect(path, timeout=3)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS enrolled (context TEXT PRIMARY KEY, "
                   "boot_label TEXT NOT NULL, uid TEXT UNIQUE, recipient TEXT UNIQUE, "
                   "assignment TEXT UNIQUE, nonce TEXT UNIQUE, challenge TEXT UNIQUE, "
                   "binding TEXT UNIQUE, reserved INTEGER NOT NULL)")
        with db:
            db.execute("INSERT INTO enrolled VALUES(?,?,?,?,?,?,?,?,?)", (
                       digest(en), ctx["ID"], ctx["UID"], ctx["Recipient"], ctx["Assignment"],
                       ctx["Nonce"], en["challenge"], en["binding"], time.time_ns()))
    finally:
        db.close()


def cost_cycles(rows):
    """Partition an already frozen cost order at a repeat, without reordering."""
    check(len(rows) % 2 == 0, "orphan request")
    seen, cycles, cycle = set(), [], []
    for a, b in zip(rows[::2], rows[1::2]):
        check(a["lot"] == b["lot"] and {a["arm"], b["arm"]} == {"guard", "control"},
              "mismatched pair")
        n = a["lot"]
        if n in seen or (cycle and a.get("phase") != cycle[-1].get("phase")):
            cycles.append(cycle)
            seen, cycle = set(), []
        seen.add(n)
        cycle.extend((a, b))
    return cycles + ([cycle] if cycle else [])


class CostBroker(c2.Broker):
    """C2 reservations in a frozen permutation rather than numeric lot order.

    The native signature and redemption paths are unchanged. The SQLite primary
    and unique keys still forbid nonce, sequence or lot reuse under this ID.
    """
    def __init__(self, *args, order, **kwargs):
        self.order = tuple(order)
        check(1 <= len(self.order) <= 10 and len(set(self.order)) == len(self.order)
              and all(type(n) is int and 1 <= n <= 10 for n in self.order), "bad cycle")
        super().__init__(*args, **kwargs)

    def ask(self, lot):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            prior = self.db.execute("SELECT n,state FROM request WHERE sid=? ORDER BY n DESC LIMIT 1",
                                    (self.sid,)).fetchone()
            check(not prior or prior[1] == "delivered", "failed or pending request")
            n = prior[0]+1 if prior else 1
            check(type(lot) is int and n <= len(self.order) and lot == self.order[n-1],
                  "outside frozen cycle")
            q = dict(session=self.sid, sequence=n, lot=lot, arm="guard", nonce=c2.nonce(),
                     box_digest=digest(self.boxes[str(lot)]))
            self.db.execute("INSERT INTO request VALUES(?,?,?,?,?,?,?,?,?)", (self.sid, n, lot,
                            q["nonce"], canon(q), time.monotonic_ns()+15_000_000_000,
                            "pending", None, None))
        return q


class Service:
    def __init__(self, c, gate, w, session):
        self.c, self.gate, self.session = c, gate, session
        check(gate.ctx["ID"] == session == c.session and Path(w) == gate.w,
              "foreign enrollment")
        c.check_guard()
        self.lock = threading.Lock()
        self.root = Path(w)/"e10-broker"
        self.root.mkdir(mode=0o700, exist_ok=False)
        self.closed = self.failed = self.installed = False
        self.broker = self.plan_digest = self.profile_sha = None
        self.position = 0
        self.exe = c.ctrl/"bin/verify-evidence"
        check(sha(self.exe.read_bytes()) == c2.PIN, "native verifier drift")
        self.sources = preflight()
        _reserve_enrollment(Path(c.d)/"e10-enrollments.sqlite3", gate.en)
        _save(self.root/"enrollment.json", dict(**self.sources, session=session, point=gate.point,
              enrollment=gate.en, recipient=gate.recipient, created_ns=time.time_ns()))
        self.boxes, self.keys = catalog(_load(os.environ["RG_E10_CACHE"]))
        _save(self.root/"guard-encrypted.json", self.boxes)
        self.control_boxes, self.control_keys = {}, {}

    def refresh(self):
        with self.lock:
            check(not self.closed and not self.failed, "closed broker")
            self.failed = True
            raw = canon(self.gate.profile())
            digest_now = sha(raw)
            # Same-filesystem replacement. Do not overwrite another owner's pin.
            current = ("test ! -e "+PROFILE if not self.installed else
                       "test \"$(sha256sum "+PROFILE+" | cut -d' ' -f1)\" = "+self.profile_sha)
            cmd = (_assert_binary(self.c)+"; test -d /run/runtimeguard; "+current+
                   "; f=$(mktemp /run/runtimeguard/rg-e10.XXXXXXXX); trap 'rm -f -- \"$f\"' EXIT; "
                   "cat > \"$f\"; chmod 0600 \"$f\"; test \"$(sha256sum \"$f\" | cut -d' ' -f1)\" = "+
                   digest_now+"; mv -T -- \"$f\" "+PROFILE)
            self.c.sh(cmd, raw, timeout=6)
            self.installed, self.profile_sha = True, digest_now
            _save(self.root/f"profile-{time.time_ns()}.json", strict(raw))
            self.failed = False
            return digest_now

    def _init_plan(self, channel):
        check(channel.expected["session"] == self.session and
              channel.plan["recipient"] == self.gate.recipient and
              channel.expected["e10"] == channel.plan, "recipient context")
        first, paired = _schedule(channel)
        self.plan_digest = digest(dict(plan=channel.plan, rows=channel.rows))
        _save(self.root/"schedule.json", dict(plan=channel.plan, rows=channel.rows))
        if paired:
            self.control_boxes, self.control_keys = catalog(_load(os.environ["RG_E10_CACHE"]))
            check(len(set(self.keys.values()) | set(self.control_keys.values())) == 20,
                  "control and guarded keys must be distinct")
            _save(self.root/"control-encrypted.json", self.control_boxes)
        g = self.gate
        check(g.policy is not None, "measure a fresh policy first")
        factory = (functools.partial(CostBroker, order=[item["lot"] for item in channel.rows[::2]])
                   if paired else c2.Broker)
        self.broker = factory(self.root/"requests.sqlite3", self.exe, g.en, g.point,
                              g.recipient, g.policy, self.boxes, self.keys, g.live, first=first)

    def _sign(self, body):
        cmd = (_assert_binary(self.c) + "; test \"$(sha256sum "+PROFILE+
               " | cut -d' ' -f1)\" = "+self.profile_sha+"; exec "+_binary(self.c))
        start = time.monotonic_ns()
        out = self.c.sh(cmd, body, timeout=6)
        _save(self.root/f"host-{self.position:03}.json", dict(input=strict(body), answer=strict(out),
              start_ns=start, end_ns=time.monotonic_ns(), profile=self.profile_sha))
        return out

    def _control(self, lot, pop):
        # Paired cost comparison only. Distinct test DEK, ciphertext and challenge.
        g = self.gate
        box = self.control_boxes[str(lot)]
        q = dict(session=self.session, sequence=self.position//2+1, lot=lot, nonce=c2.nonce(),
                 arm="control", box_digest=digest(box))
        deadline = time.monotonic()+15
        with g.transaction():
            proof = pop(canon(q))
            pub = c2.load(g.recipient)
            pub.verify(c2.raw(proof), canon(q), c2.pss(), c2.hashes.SHA256())
            check(g.live()["active"] is True, "inactive control decision")
            wrapped = pub.encrypt(self.control_keys[str(lot)], c2.oaep(q))
            check(time.monotonic() < deadline, "expired control proof")
            verdict = dict(valid=True, authorized_and_compliant=True, signature_verified=False,
                           reason="grant", scope="recipient-and-decision-only")
            return q, dict(id=digest(q), verdict=verdict, delivered=True, wrapped=c2.b64(wrapped)), box

    def ready(self, arm):
        """Check the latest independently observed tip before spending a nonce."""
        check(arm in ("control", "guard"), "unknown arm")
        with self.gate.lock:
            if self.closed or self.failed or not self.installed or not self.gate.snap:
                return False
            expires = self.gate.snap["expires"]
            if int(time.time()) >= expires:
                return False
            return arm == "control" or self.gate.seq > getattr(self, "last_guard", 0)

    def release(self, arm, lot, channel):
        with self.lock, self.gate.lock:
            check(self.ready(arm), "broker unavailable or waiting for new T")
            self.failed = True
            if self.broker is None:
                self._init_plan(channel)
            check(self.plan_digest == digest(dict(plan=channel.plan, rows=channel.rows)) and
                  self.position == channel.position and self.position < len(channel.rows) and
                  channel.rows[self.position] == dict(arm=arm, lot=lot) and type(lot) is int and
                  time.time() < channel.plan["deadline"], "unexpected request")
            base = self.root / f"{self.position:03}"
            _save(base.with_suffix(".reserved"), dict(lot=lot, arm=arm, utc_ns=time.time_ns(),
                  native_tip=sha(self.gate.read_tip()), profile=self.profile_sha))

            def pop(request):
                _save(base.with_suffix(".request"), strict(request))
                proof = channel.recipient_proof(request)
                _save(base.with_suffix(".possession"), dict(signature=proof))
                return proof

            start = time.monotonic_ns()
            if arm == "guard":
                q, reply = self.gate.release(self.broker, lot, self._sign, pop)
                box = self.boxes[str(lot)]
                self.last_guard = reply["verdict"]["report_sequence"]
            else:
                check(arm == "control" and self.control_keys, "unplanned control")
                q, reply, box = self._control(lot, pop)
            _save(base.with_suffix(".reply"), dict(reply=reply, start_ns=start,
                  end_ns=time.monotonic_ns(), utc_ns=time.time_ns()))
            self.position += 1
            self.failed = not reply["delivered"]
            return q, reply, box

    def close(self):
        with self.lock:
            if self.closed:
                return
            try:
                if self.installed:
                    self.c.sh("test \"$(sha256sum "+PROFILE+" | cut -d' ' -f1)\" = "+
                              self.profile_sha+"; rm -- "+PROFILE, timeout=6)
                    self.installed = False
            finally:
                if self.broker:
                    self.broker.close()
                    self.broker = None
                self.keys.clear()
                self.control_keys.clear()
                self.closed = True
