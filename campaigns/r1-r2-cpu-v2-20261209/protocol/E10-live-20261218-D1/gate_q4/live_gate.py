"""External A11/C2 interlock. Never imported into the measured workload.

Call install_recipient before A11 attestation. Instantiate Gate immediately
after it, reattest on each verified refresh. The trusted external controller
owns the snapshot, assignment, policy, trust anchors and spool. The workload
supplies only its possession proof over the broker's exact request.
"""
import base64
import copy
import importlib.util
import inspect
import re
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

C2 = Path(__file__).resolve().parents[2] / "E10-vtpm-20261218-C2"
# Keep the C2 controller namespace separate from H0's generated controller.
_path = sys.path[:]
try:
    sys.path.insert(0, str(C2))
    spec = importlib.util.spec_from_file_location("rg_c2_controller", C2 / "controller.py")
    c2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c2)
finally:
    sys.path[:] = _path
check, sha, strict = c2.check, c2.sha, c2.reports.strict
ASSIGNMENT = "77a1013b196733ac6f52114dc646b0af4644073fddbd68e12c2df0a12b89f809"


def install_recipient(assignment_control, recipient, uid, session, admit_module):
    """Bind the attested session to this Pod's fresh recipient, before quoting."""
    c2.delivery_id(recipient)
    check(c2.load(recipient).key_size == 3072, "expected RSA-3072")
    old = assignment_control.attestation
    check(admit_module.attestation is old, "unexpected A11 alias")
    source = c2.with_recipient(inspect.getsource(old))
    scope = old.__globals__.copy()

    def recipient_for_leaf(sid, m, alloc, pin):
        leaf = pin["leaf"]
        check(sid == session and m["UID"] == leaf["UID"] == uid, "recipient identity")
        check(alloc == leaf["AssignmentSHA256"] == sha(assignment_control.wire(m)), "recipient assignment")
        check(str(leaf["Cgroup"]) == m["Cgroup"] and leaf["GPU"] == m["GPU"], "recipient leaf")
        return recipient

    scope.update(delivery_id=c2.delivery_id, recipient_for_leaf=recipient_for_leaf)
    exec(compile(source, "<A11 recipient binding>", "exec"), scope)
    replacement = scope["attestation"]
    assignment_control.attestation = admit_module.attestation = replacement

    def restore():
        check(assignment_control.attestation is replacement and
              admit_module.attestation is replacement, "recipient alias drift")
        assignment_control.attestation = admit_module.attestation = old
    return restore


def _read(p):
    return strict(p.read_bytes())


def _assignment(a, w, expected):
    exe = a.ctrl / "bin/h0-assignment"
    check(sha(exe.read_bytes()) == ASSIGNMENT, "assignment verifier drift")
    proc = subprocess.run([exe, w/"expected", sha(expected), w/"bundle"],
                          capture_output=True, timeout=5)
    check(proc.returncode == 0, "external assignment verification")
    receipt = strict(proc.stdout)
    check(receipt == _read(w/"external"), "assignment receipt drift")
    return receipt


def _point(bundle, name):
    area = base64.b64decode(bundle["TPM"]["Public"], validate=True)
    check("000b" + sha(area) == name and area[-68:-66] == area[-34:-32] == b"\0\x20",
          "uncertified TPM point")
    value = b"\x04" + area[-66:-34] + area[-32:]
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), value)
    return value.hex()


def _validate_refresh(old, new, old_point, new_point, previous_at, issued, seen):
    """Same certified key, target and assignment. Only fresh challenges may rotate."""
    ctx = new["Session"]
    check(ctx["Nonce"] not in seen and previous_at < issued < previous_at+50 and
          ctx == dict(old["Session"], Nonce=ctx["Nonce"]) and old_point == new_point,
          "changed or expired re-attestation")
    check(new == dict(old, Session=ctx, Request=new["Request"],
                      GPUKeyDER=new["GPUKeyDER"], KeyID=new["KeyID"]), "platform drift")


def verify_observation(chain, ctx, binding, archive_root, report, *, seq_before, prior, epoch):
    """Read-only check shared by the live observer and historical replay."""
    tip = chain["tip"]
    n = tip["status"]["evidenceSequence"]
    check(type(n) is int and 0 < n <= 100000 and n >= seq_before, "tip rollback")
    uid = ctx["UID"]
    key = f"{n:020d}.published.json"
    raw = c2.raw(chain["reports"][uid + "/" + key])
    archived = archive_root / uid
    rel = archived / key
    check(rel.read_bytes() == raw and (n > seq_before or raw == prior), "spool mismatch")
    native = strict(raw)
    status = c2.validate_identity(native, ctx, binding)
    check(native["spec"] == tip["spec"] and status == tip["status"], "API and spool diverged")
    check(epoch in (None, status["monitorEpoch"]) and status["monitorEpoch"],
          "monitor restart")
    # capture() has already verified the full chain and all signatures. Revalidate each
    # committed fragment's immutable digest and predecessor, not just the tip.
    items = []
    for seq in range(1, n+1):
        prefix = archived / f"{seq:020d}"
        item = prefix.with_suffix(".published.json").read_bytes()
        seal = _read(prefix.with_suffix(".verified"))
        check(seal["raw"] == sha(item) and seal["valid"] is True, "unverified fragment")
        items.append(strict(item))
    digest = c2.reports.validate(items, uid, int(ctx["Cgroup"]), status["monitorEpoch"],
                                 binding, n)
    check(report["valid"] is True and type(report["authorized_and_compliant"]) is bool
          and report["count"] == n and report["uid"] == uid
          and report["digest"] == digest and report["epoch"] == status["monitorEpoch"]
          and report["binding_hash"] == binding
          and report["leaf"] == int(ctx["Cgroup"]) and report["generation"] == ctx["Generation"]
          and report["decision_hash"] == ctx["Decision"] and report["policy_hash"] == ctx["Policy"],
          "wrong collect() result")
    return n, raw


class Gate:
    """One external owner and one pinned Pod for the lifetime of an enrollment."""

    def __init__(self, admit_module, w, record, pins, recipient):
        self.a, self.w = admit_module, Path(w)
        self.record, self.pins = copy.deepcopy(record), copy.deepcopy(pins)
        self.recipient = recipient
        self.lock = threading.RLock()
        self.snap = self.tip = self.policy = self.map_digest = self.epoch = None
        self.seq = 0
        self.withdrawn = False
        self.seen = set()
        self.pin, self.ob = _read(self.w/"pin"), _read(self.w/"observation")
        self.mapping = _read(self.w/"mapping")
        self.first = _read(self.w/"permit")
        self.trust = _read(self.w/"tpm")
        self._platform(self.w)
        self._permit(self.first, int(time.time()))
        self.profile()

    def _platform(self, sub):
        a = self.a
        a.check_guard()
        expected = (sub/"expected").read_bytes()
        p = strict(expected)
        v, m = p["Verifier"], p["Mapping"]
        ctx, leaf, ob = v["Session"], self.pin["leaf"], self.ob
        check(v == _read(sub/"verifier") and m == self.mapping, "assignment sources")
        check(self.record["uid"] == ctx["UID"] == ob["UID"] and self.record["pod"] == ob["Pod"]
              and self.record["node"] == ctx["Node"] == ob["Node"], "wrong target")
        check(ctx["ID"] == a.session and ctx["Recipient"] == c2.delivery_id(self.recipient)
              and ctx["Assignment"] == leaf["AssignmentSHA256"] == sha(a.wire(m))
              and ctx["Generation"] == leaf["Generation"] and ctx["Cgroup"] == str(leaf["Cgroup"])
              and ctx["Image"] == ob["Image"].split("@sha256:")[-1]
              and leaf["ImageDigest"] == ob["Image"] and ctx["Model"] == leaf["ModelDigest"]
              and m["RuntimeClass"] == "nvidia", "session identity")
        for key in ("Node", "UID", "GPU", "Cgroup", "Image", "Model"):
            check(ctx[key] == m[key], "assignment " + key)
        for key in ("Node", "UID", "GPU", "Boot", "PID", "Cgroup", "PodSpecHash", "RuntimeClass"):
            check(m[key] == ob[key], "observed " + key)
        check(m["Container"] == ob["ContainerID"] and m["Name"] == ob["Container"] == "vllm",
              "wrong container")
        check(v["VM"] == m["VM"] and v["UEID"] == m["UEID"]
              and c2.raw(v["PCRComposite"]).hex() == self.trust["Composite"], "platform pins")
        check(re.fullmatch("[0-9a-f]{64}", ctx["Nonce"]) and ctx["Nonce"] not in self.seen,
              "repeated challenge")
        receipt = _assignment(a, sub, expected)
        now = int(time.time())
        check(p["Issued"] <= now < p["Expires"] == p["Issued"]+15, "assignment replay")
        check(receipt["Challenge"] == sha(a.wire(dict(Domain="RuntimeGuard/session/v1", Session=ctx)))
              and receipt["hardware_verified"] is False and receipt["may_release"] is False,
              "unexpected assignment authority")
        pt = _point(_read(sub/"bundle"), ctx["KeyName"])
        candidate = c2.profile(ctx, receipt, _read(sub/"tpm"), self.recipient, p["Expires"])
        if self.seen:
            _validate_refresh(self.verifier, v, self.point, pt, self.attested, p["Issued"], self.seen)
        else:
            self.authority, self.ctx, self.point = receipt, ctx, pt
            self.verifier, self.en = v, candidate["Enrollment"]
            self._en_hash = c2.digest(self.en)
        self.attested = p["Issued"]
        self.seen.add(ctx["Nonce"])

    def reattest(self, sub):
        with self.lock:
            self.snap = None
            self._platform(Path(sub))

    def _permit(self, signed, now):
        a, b = self.a, signed["Body"]
        a.ass.public_key().verify(bytes.fromhex(signed["Signature"]),
                                  b"RuntimeGuard/GPU/assignment/v1\0" + a.wire(b))
        check(b["Issued"] <= now < b["Expires"] <= b["Issued"]+15, "stale permit")
        check(b == dict(self.first["Body"], Issued=b["Issued"], Expires=b["Expires"]),
              "permit changed")
        ctx, m, auth = self.ctx, self.mapping, self.authority
        check(b == dict(Session=ctx["ID"], Boot=m["Boot"], Container=m["Container"],
                        Name=m["Name"], PID=m["PID"], Binding=auth["Binding"],
                        Decision=ctx["Decision"], Policy=ctx["Policy"], Evidence=auth["Evidence"],
                        Challenge=auth["Challenge"], KeyName=ctx["KeyName"], Issued=b["Issued"],
                        Expires=b["Expires"], Leaf=self.pin["leaf"]), "cross-session permit")

    def profile(self):
        with self.lock:
            self.a.check_guard()
            check(c2.digest(self.en) == self._en_hash, "enrollment drift")
            expires = min(self.attested+50, _read(self.w/"payload")["expires_at"])
            return c2.profile(self.ctx, self.authority, self.trust, self.recipient, expires)

    def _decision(self):
        # Authoritative API LIST, never convert a timeout or transport failure to revocation.
        a, w, ctx = self.a, self.w, self.ctx
        d = _read(w/"decision")
        name = self.pin["decision"]["name"]
        p = strict(self.policy)
        owner, = [r for r in p["metadata"]["ownerReferences"]
                  if r["kind"] == "AIPlacementDecision" and r["name"] == name and r["controller"] is True]
        # kubectl's generic List can omit the collection version even when
        # individual objects carry a resourceVersion. Inspect the API response.
        raw = a.kub("get --raw=/apis/aiops.imperium.io/v1alpha1/namespaces/rg-h0/aiplacementdecisions")
        result = strict(raw)
        check(result.get("apiVersion") == "aiops.imperium.io/v1alpha1" and
              result.get("kind") == "AIPlacementDecisionList" and isinstance(result.get("items"), list)
              and result["metadata"]["resourceVersion"] and not result["metadata"].get("continue"),
              "incomplete D list")
        rows = [r for r in result["items"] if r["metadata"]["name"] == name]
        if self.withdrawn:
            check(not rows and not any(r["spec"].get("targetRef") == self.pin["target"]
                                       for r in result["items"]), "decision not withdrawn")
            return False
        r, = rows
        md, status = r["metadata"], r["status"]
        token = (w/"token").read_bytes()
        check(not md.get("deletionTimestamp") and md["uid"] == owner["uid"] and
              md["namespace"] == d["metadata"]["namespace"] == "rg-h0" and
              md["name"] == d["metadata"]["name"] and
              md["annotations"]["ai.sovereign.io/placement-token"].encode() == token and
              md["generation"] == status["observedGeneration"] == 1 and
              status["decision"] == "allow" and status.get("simulated", False) is False and
              status["nodeName"] == ctx["Node"] and
              r["spec"]["targetRef"] == d["spec"]["targetRef"] == self.pin["target"] and
              r["spec"]["policyRef"] == d["spec"]["policyRef"] and
              r["spec"]["placementToken"] == d["spec"]["placementToken"], "D not current")
        trace = a.audit.verify(token, p["spec"], bytes.fromhex((a.d/"decision.pub").read_text()),
                               self.pin, int(time.time()))
        check(trace["decisionHash"] == ctx["Decision"] and trace["policyHash"] == ctx["Policy"],
              "D-P derivation")
        return True

    def confirm_withdrawal(self):
        """Only after controller-confirmed deletion of the previously verified D UID."""
        with self.lock:
            self._current()
            check(not self.withdrawn, "withdrawal already recorded")
            self.withdrawn = True
            check(self._decision() is False, "withdrawal unconfirmed")

    def observe(self, x, report, last_permit):
        """Consume the exact trusted A11 snapshot and matching collect() output."""
        with self.lock:
            self.snap = None
            self.a.check_guard()
            now = int(time.time())
            self._permit(last_permit, now)
            check(_read(self.w/"checked-T") == dict(signatures_consistent=True,
                  hardware_verified=False, may_release=False), "missing initial T")
            check(x["ob"]["Phase"] == "running" and x["ob"]["ContainerDeviceObserved"] is True
                  and now-5 <= x["utc"] < now+2, "stale or inactive observation")
            policy = (self.w/"active").read_bytes()
            check(self.policy is None or policy == self.policy, "P changed")
            p = strict(policy)
            mapped = self.a.match(x, self.ob, self.pins, p)
            check(re.fullmatch("[0-9a-f]{64}", mapped) and self.map_digest in (None, mapped),
                  "effective maps drift")
            self.map_digest = mapped
            ctx = self.ctx
            live, = x["policies"]
            check(p["spec"]["enforcementMode"] == "enforce" and
                  live["status"]["appliedCgroupIDs"] == [ctx["Cgroup"]] and
                  live["status"]["appliedPolicyGeneration"] == ctx["Generation"], "P not applied")
            self.policy = policy
            n, raw = verify_observation(x["chain"], ctx, self.en["binding"], self.w/"archive",
                                        report, seq_before=self.seq, prior=self.tip, epoch=self.epoch)
            self.epoch, self.seq, self.tip = report["epoch"], n, raw
            checked = min(now, int(x["utc"]))
            self.snap = dict(checked=checked, expires=min(checked+6, last_permit["Body"]["Expires"],
                             self.profile()["Expires"]), enrollment=self._en_hash, point=self.point,
                             policy=sha(policy), tip=sha(raw), recipient=ctx["Recipient"],
                             platform=True, allocation=True, certificate=True, derivation=True,
                             identity=True, continuous_chain=True, enforce=True)
            self._current()
            return raw

    def _current(self):
        self.a.check_guard()
        check(self.snap is not None and self.snap["checked"] <= int(time.time()) < self.snap["expires"],
              "fresh independent observation required")
        check(self.snap["tip"] == sha(self.tip) and self.snap["policy"] == sha(self.policy)
              and self.snap["enrollment"] == c2.digest(self.en), "snapshot mutated")

    def read_tip(self):
        with self.lock:
            self._current()
            return self.tip

    def live(self):
        """C2 calls twice on a grant. Recheck D and expiry on both sides of verification."""
        with self.lock:
            self._current()
            active = self._decision()
            self._current()
            return dict(self.snap, active=active)

    def acquire(self, last_permit, epoch=None):
        """Sample, archive and bind one trusted tip. Never read a tip selected by the Pod."""
        with self.lock:
            self.snap = None
            x = self.a.snapshot(self.w, self.record, self.pins, "running", self.seq)
            report = self.a.collect(self.w, x, self.epoch or epoch)
            self.observe(x, report, last_permit)
            return report

    @contextmanager
    def transaction(self):
        """Exclude all concurrent monitor updates through proof verification and key wrapping."""
        with self.lock:
            self._current()
            try:
                yield self
            finally:
                self.snap = None

    def release(self, broker, lot, host_sign, recipient_proof):
        with self.transaction():
            check(broker.live == self.live and broker.en == self.en and broker.recipient == self.recipient
                  and broker.point == self.point and broker.policy == self.policy, "broker enrollment drift")
            return c2.release_one(broker, lot, self.read_tip, host_sign, recipient_proof)
