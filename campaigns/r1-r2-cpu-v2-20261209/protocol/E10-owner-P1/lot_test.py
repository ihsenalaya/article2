"""Private CPU integration exercise for P1. No GPU or live report claimed.

Uses the installed D10 delivery loop, C2 guarded broker, real encrypted CFPB
test corpus and signed command/response protocol. Simulates the native T
issuer/verifier, host signer, OCI observation, transport and model outputs
with ephemeral local keys. No token, key, complaint or prediction is logged.
"""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

import lot
from attestation import raw, obj, strict, wire, sha, need


def prepare(state):
    config = obj(state/"e10-d10-build/env")
    sys.path.extend(config["PYTHONPATH"].split(":"))
    for name in ("RG_E10_CACHE", "RG_E10_SIGNER"):
        os.environ[name] = config[name]
    import delivery
    return delivery


def trial(root, delivery, verifier):
    guest = delivery.e10_channel.w
    c2 = delivery.live_gate.c2
    slot = "P1-CPU-LOT-TEST"
    work = root/"app"
    work.mkdir(mode=0o700)
    pair = ed25519.Ed25519PrivateKey.generate()
    recipient = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    point_key = ec.generate_private_key(ec.SECP256R1())
    point = point_key.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint)
    area = bytes(52) + b"\0 " + point[1:33] + b"\0 " + point[33:]
    sid = "P1-CPU-SIMULATION"
    identity = dict(ID=sid, UID="test-uid", Node="test-node", Cgroup="6101", Generation=1,
                    Recipient=sha(guest.un64(guest.spki(recipient))), Decision=secrets.token_hex(32),
                    Policy=secrets.token_hex(32), Nonce=secrets.token_hex(32),
                    Assignment=secrets.token_hex(32), KeyName="000b" + sha(area))
    en = dict(session=identity, binding=secrets.token_hex(32), evidence=secrets.token_hex(32),
              challenge=secrets.token_hex(32))
    ctx = dict(session=sid, uid=identity["UID"], node=identity["Node"], leaf=6101,
               generation=1, decision_hash=identity["Decision"], policy_hash=identity["Policy"],
               binding_hash=en["binding"], assignment_hash=identity["Assignment"],
               attestation_hash=en["evidence"])
    policy = b'{"cpu_test":true}'
    stamp = int(time.time())
    def iso(t):
        return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")
    status = dict(decisionHash=identity["Decision"], policyHash=identity["Policy"],
                  evidenceMode="real", cgroupID="6101", podUID=identity["UID"], policyGeneration=1,
                  trustBinding=en["binding"], evidenceSequence=1, conformance="conform",
                  authorizationState="authorized", lastHeartbeat=iso(stamp),
                  signature=dict(issuedAt=iso(stamp), expiresAt=iso(stamp+15)))
    # This fixture is disposable and labelled at both report and session scope.
    report = wire(dict(cpu_simulation=True, spec=dict(nodeName="test-node"), status=status))
    signature = point_key.sign(report, ec.ECDSA(hashes.SHA256()))
    simulated = dict(valid=True, authorized_and_compliant=True,
                     checks=[dict(name=k, passed=True) for k in ("signature", "gpu-policy-material",
                             "gpu-freshness", "policy-hash", "tpm-profile", "decision-hash", "policy-generation")])
    folder = work/"archive/test-uid"
    folder.mkdir(parents=True)
    (folder/"00000000000000000001.published.json").write_bytes(report)
    (folder/"00000000000000000001.verified").write_bytes(wire(dict(simulated, raw=sha(report))))
    (work/"bundle").write_bytes(wire(dict(TPM=dict(Public=guest.b64(area)))))
    (work/"payload").write_bytes(wire(dict(expires_at=stamp+270)))
    (root/"switch-deadline").write_bytes(wire(stamp+440))
    (root/slot).write_bytes(wire(lot.plan(slot)))

    class ECDSAFixture(c2.IsolatedVerifier):
        def run(self, policy_bytes, key_hex, binding, data):
            need(policy_bytes == policy and key_hex == point.hex() and binding == en["binding"])
            point_key.public_key().verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return subprocess.CompletedProcess([], 0, wire(simulated), b"")

    class Gate:
        def __init__(self):
            self.ctx, self.w, self.recipient = identity, work, guest.spki(recipient)
            self.point, self.en, self.policy, self.seq = point.hex(), en, policy, 1
            self.lock = threading.RLock()
            self.snap = None

        def profile(self):
            return dict(Enrollment=self.en, Expires=stamp+30, simulation=True)

        def observe(self, x, report_summary, last):
            self.snap = dict(expires=stamp+10)

        def read_tip(self):
            return report

        def live(self):
            return dict(expires=stamp+10, checked=stamp, enrollment=c2.digest(en), point=self.point,
                        policy=sha(policy), tip=sha(report), recipient=identity["Recipient"],
                        platform=True, allocation=True, certificate=True, derivation=True,
                        identity=True, continuous_chain=True, enforce=True, active=True)

        def release(self, broker, n, sign, proof):
            return c2.release_one(broker, n, self.read_tip, sign, proof)

    def simulate_host(cmd, body=None, timeout=None):
        # No shell command is executed. No key is placed on the filesystem.
        if body is not None and "Request" in strict(body):
            q = strict(body)["Request"]
            canonical = c2.check_companion.__globals__["countersign_bytes"](en, report, q)
            signature = point_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
            return wire(dict(signature=guest.b64(signature), native_sha256=sha(report)))
        return b""

    def classify(records, ids):
        need(len(records) == 10 and [r["id"] for r in records] == ids)
        return [dict(id=i, product=lot.PRODUCT[32], generated_tokens=1, token_id=32,
                     elapsed_ns=1, input_tokens=16) for i in ids]

    c = SimpleNamespace(session=sid, ctrl=verifier.parent.parent, d=root, path="local-test",
                        local=obj, check_guard=lambda: None, sh=simulate_host, sha=sha,
                        note=lambda *args, **kwargs: None, progress=lambda: None)
    undo = lot.install(delivery, slot, verifier=verifier)
    with patch.dict(os.environ, RG_E10_CYCLE=slot):
        cycle = delivery.Cycle(c, work, {"uid": identity["UID"]}, {}, pair, {"Cgroup": "6101"})
        cycle.live = Gate()
        cycle.recipient = guest.spki(recipient)
        cycle.secret = False
        delivery.keep(cycle.root/"enrolled", dict(recipient=cycle.recipient, session=sid, uid=identity["UID"]))
        queue = {}
        def send(name, data):
            delivery.keep(cycle.root/("tx-"+name), data)
            index = user.index
            queue[index] = user.step(data)

        def receive(index):
            data = queue.pop(index)
            delivery.keep(cycle.root/f"rx-{index:04}", data)
            return data

        cycle.send, cycle.recv = send, receive
        cycle.configure(ctx)
        sentinel = dict(cpu_simulation=True, engine="vllm", cuda_sentinel=True, finite=True)
        user = guest.Recipient(ctx, pair.public_key(), recipient, classify)
        queue[0] = user.ready(sentinel)
        logs = b"E10 " + queue[0] + b"\n"
        try:
            last = dict(Body=dict(Expires=stamp+15))
            cycle.handle(logs, {}, dict(count=1), last, stamp)
            need(cycle.broker is not None)
            cycle.broker.exe = ECDSAFixture()
            cycle.handle(logs, {}, dict(count=1), last, stamp)
            cycle.task.result(timeout=3)
            cycle.handle(logs, {}, dict(count=1), last, stamp)
            need(cycle.p1_reviewed and cycle.channel.closed and user.closed)
            lot.confirm(cycle, sentinel)
            (work/"result").write_bytes(wire(sentinel))
            (work/"device-sampled").write_bytes(wire(dict(digest=sha(wire(sentinel)))))
            public = pair.public_key().public_bytes_raw()
            def check():
                return lot.finalize(work, slot, public, cycle.channel.ctx, delivery)
            summary = check()
            need(summary["classifications"] == 10 and summary["guarded_deliveries"] == 1)
            for item in (cycle.root/"rx-0001", cycle.root/"batch-01",
                         work/"e10-broker/000.reply", work/"device-sampled"):
                original = raw(item)
                item.write_bytes(b"{}")
                try:
                    check()
                except (KeyError, ValueError):
                    pass
                else:
                    raise AssertionError("altered receipt accepted")
                finally:
                    item.write_bytes(original)
            need(summary == check())
        finally:
            cycle.close()
            undo()
    need(c2.PIN == lot.LEGACY_VERIFIER and c2.live_verdict.__globals__["PIN"] == lot.LEGACY_VERIFIER)
    return dict(cpu_simulation=True, real_C2=True, hardware=False, model=False,
                real_guarded_test_keys=1, actual_CFPB_records=10, simulated_predictions=10,
                commands=summary["commands"], responses=summary["responses"],
                rejected_mutations=4, formal_attempts=0)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("state", type=Path)
    cli.add_argument("verifier", type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        result = trial(Path(folder), prepare(args.state), args.verifier.absolute())
        print(wire(result, canon=True).decode())
