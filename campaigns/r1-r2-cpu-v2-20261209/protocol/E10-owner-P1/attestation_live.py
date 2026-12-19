"""P1 extension of the N10 external admission controller.

No orchestration, credential discovery, provisioning or authorization occurs
at import time. The caller supplies one guarded controller, a pinned trust
baseline and one frozen presentation plan. No legacy permit is issued.

The enrollment challenge, TPM pin and trustBinding identify the first
certification throughout a session. Each later pair of component commitments
covers its own freshly challenged signed evidence. Its observation times
are never reset by short permit renewals. The archived verifier transcript
carries the fresh nonce and the same session apart from that nonce.
"""
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

from attestation import (
    AcquisitionError, FAMILIES, MAP_ORDER, TPM_ORDER, assess, challenge, dec,
    fixed, inventory, load_source, need, obj, permit_verdict, present, raw,
    references, sha, strict, wire,
)


ASSIGNMENT = "77a1013b196733ac6f52114dc646b0af4644073fddbd68e12c2df0a12b89f809"
DOMAIN = b"RuntimeGuard/GPU/assignment/v1\0"


def _save(path, value):
    data = value if type(value) is bytes else wire(value)
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _validate_target(m, alloc, leaf, pins, baseline, ref):
    fixed(m, MAP_ORDER)
    need(m["Name"] == "vllm" and m["RuntimeClass"] == "nvidia")
    need(sha(wire(m)) == alloc == leaf["AssignmentSHA256"])
    need(all(m[k] == leaf[k] for k in ("UID", "GPU", "Node", "PodSpecHash", "RuntimeClass")))
    need(m["Cgroup"] == str(leaf["Cgroup"]) and m["Model"] == leaf["ModelDigest"])
    need(leaf["ImageDigest"].endswith("@sha256:" + m["Image"]))
    need(m["VM"] == baseline["VM"] == pins["vm"]["VM"])
    need(m["UEID"] == pins["gpu"]["UEID"] and sha(m["GPU"].encode()) == pins["gpu_uuid_sha256"])
    need(ref["KeyName"] == pins["t_name"] and baseline["AKHash"] == pins["ak_sha256"])
    need(baseline["Product"] == pins["vm"]["Product"])
    need(baseline["Measurement"] == dec(pins["vm"]["Measurement"]).hex())
    need(baseline["Composite"] == ref["Composite"] == references(pins)["vm_pcr_sha256"])


def _collect(a, w, m, ctx, baseline):
    # These are the N10 hardware collectors. No call to the old combined
    # attestation+grant function is allowed before subset selection.
    nonce = challenge(ctx)
    started = int(time.time())
    _save(w/"challenge-v1", dict(session=ctx, challenge=nonce, started=started))
    basepin = dict(baseline, Name=ctx["KeyName"], Challenge=nonce, Expires=started + 95)

    def enroll():
        result = a.sh("cd " + a.path + " && cat >challenge.json && " + a.host +
                      "/h0-enroll quote challenge.json", wire(basepin), timeout=45)
        _save(w/"enrollment", result)
        return strict(result)

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        task = pool.submit(enroll)
        gpu = a.device(w, nonce, m["GPU"])
        result = task.result()
    nv = dec(result["NV"])
    hcl = nv[:int.from_bytes(nv[8:12], "little")]
    proof = dict(HCL=base64.b64encode(hcl).decode(), VCEK=result["VCEK"],
                 OverallToken=gpu["Overall"], DeviceToken=gpu["Device"], TPM=result["Proof"])
    request = dict(Lot=1, Sequence=1, Nonce=secrets.token_hex(32))
    need(request["Nonce"] != ctx["Nonce"])
    verifier = dict(Session=ctx, Request=request, VM=m["VM"], Product=baseline["Product"],
                    Measurement=base64.b64encode(bytes.fromhex(baseline["Measurement"])).decode(),
                    PCRComposite=base64.b64encode(bytes.fromhex(baseline["Composite"])).decode(),
                    GPUKeyDER=gpu["DER"], KeyID=gpu["KeyID"], Algorithm="ES384",
                    UEID=m["UEID"], Driver=gpu["Driver"], VBIOS=gpu["VBIOS"], Model="GH100")
    _save(w/"bundle", proof)
    _save(w/"verifier", verifier)
    return verifier, started


def _submit(w, source, omit):
    chosen, manifest = present(source, omit)
    folder = w/"presentation"
    folder.mkdir(mode=0o700)
    for name, data in chosen.items():
        _save(folder / name, data)
    _save(w/"presentation-manifest", manifest)
    return _submitted(folder, manifest["presented"])


def _submitted(folder, expected):
    names = {path.name for path in folder.iterdir()}
    need(names == set(expected) and names <= set(FAMILIES))
    data = {k: raw(folder/k) for k in names}
    need(inventory(data) == expected)
    return data


def _assessment(subset, pins, ctx, issued, started, now, max_age):
    need(0 <= now-started < max_age and started <= issued <= now)
    result = assess(subset, pins=pins, session=ctx, issued_at=issued, now=now, max_age=max_age)
    # A TPM quote authenticates a fresh challenge, not its UTC time. Use
    # the conservative lower endpoint from before both acquisition calls.
    if result["vm"]["state"] == "valid":
        result["vm"]["issued"] = started
    return result


def _assignment(a, w, ctx, nonce, env, subset):
    # Only permitted when BOTH submitted families have been checked. Rebuild
    # the verifier input from those exact bytes, without a source fallback.
    vm, gpu = strict(subset["vm"]), strict(subset["gpu"])
    bundle = dict(HCL=vm["hcl"], VCEK=vm["vcek"], OverallToken=gpu["overall"],
                  DeviceToken=gpu["device"], TPM=fixed(vm["tpm"], TPM_ORDER))
    need(wire(bundle) == raw(w/"bundle") and wire(env) == raw(w/"expected"))
    exe = a.ctrl / "bin/h0-assignment"
    need(sha(exe.read_bytes()) == ASSIGNMENT)
    cmd = [exe, w/"expected", sha(wire(env)), w/"bundle"]
    check = subprocess.run(cmd, capture_output=True, timeout=5)
    _save(w/"external-error", check.stderr)
    _save(w/"external", check.stdout)
    need(check.returncode == 0)
    record = strict(check.stdout)
    need(record["Assignment"] == ctx["Assignment"] and record["Challenge"] == nonce)
    need(record["Session"] == ctx["ID"] and record["KeyName"] == ctx["KeyName"])
    need(record["Evidence"] == sha(wire(bundle)))
    need(record["hardware_verified"] is False and record["may_release"] is False)
    return record


def _partial(w, ctx, nonce, subset):
    # Keep a process-local TPM pin for a signed agent refusal only. Neither
    # this commitment nor a GPU-only result certifies a joint enrollment.
    observed = inventory(subset)
    transcript = dict(Domain="RuntimeGuard/P1/partial/v1", Session=ctx, Challenge=nonce,
                      Presented=observed)
    record = dict(Assignment=ctx["Assignment"], Binding=sha(wire(transcript, canon=True)),
                  Challenge=nonce, Evidence=sha(wire(observed, canon=True)),
                  KeyName=ctx["KeyName"], Session=ctx["ID"],
                  hardware_verified=False, may_release=False)
    _save(w/"partial-external", record)
    return record


def _body(ctx, mapping, record, leaf, issued, expiry, verdict):
    return dict(Session=ctx["ID"], Boot=mapping["Boot"], Container=mapping["Container"],
                Name=mapping["Name"], PID=mapping["PID"], Binding=record["Binding"],
                Decision=ctx["Decision"], Policy=ctx["Policy"], Evidence=record["Evidence"],
                Challenge=record["Challenge"], KeyName=ctx["KeyName"], Issued=issued,
                Expires=expiry, Leaf=leaf, OwnerVerdict=verdict)


def acquire(a, w, m, alloc, pin, trace, recipient_sha256, *, pins, omit=None, max_age=50):
    """Replace N10 assignment_control.attestation for one specific P1 request.

    Return the TPM context and signed observations. Never rely on this
    function to decide model compliance. For an omission the only valid
    caller is the denial observer. There is deliberately no 'external'
    receipt that Gate or the broker could use for a positive path.
    """
    a.check_guard()
    need(omit in (None, "vm", "gpu") and type(max_age) is int and 0 < max_age <= 50)
    w = Path(w).absolute()
    need(w.is_dir() and w.resolve() == w)
    need(not any((w/f).exists() for f in ("permit", "expected", "challenge-v1", "bundle",
             "external", "partial-external", "enrollment", "nras", "presentation")))
    ref = obj(a.home/"private/enrolled-a2.json")
    baseline = obj(a.home/"private/enrollment-pin.json")
    leaf = pin["leaf"]
    _validate_target(m, alloc, leaf, pins, baseline, ref)
    ctx = dict(ID=a.session, Nonce=secrets.token_hex(32), Decision=trace["decisionHash"],
               Policy=trace["policyHash"], Node=m["Node"], UID=m["UID"], Cgroup=m["Cgroup"],
               Generation=leaf["Generation"], KeyName=ref["KeyName"], Recipient=recipient_sha256,
               GPU=m["GPU"], Assignment=alloc, Image=m["Image"], Model=m["Model"])
    nonce = challenge(ctx)
    try:
        verifier, started = _collect(a, w, m, ctx, baseline)
        source = load_source(w)
    except Exception as exc:
        _save(w/"acquisition-error", dict(stage="collector", state="acquisition_error",
                                          exception=type(exc).__name__))
        raise AcquisitionError("hardware collection failed") from exc
    selected = _submit(w, source, omit)
    stamp = int(time.time())
    env = dict(Verifier=verifier, Mapping=m, Issued=stamp, Expires=stamp+15)
    _save(w/"expected", env)
    result = _assessment(selected, pins, ctx, stamp, started, int(time.time()), max_age)
    _save(w/"component-assessment", result)
    need(all(result[f]["state"] == ("absent" if f == omit else "valid") for f in FAMILIES))
    if omit is not None:
        record = _partial(w, ctx, nonce, selected)
    else:
        record = _assignment(a, w, ctx, nonce, env, selected)
    verdict = permit_verdict(result, ctx)
    expiry = min([stamp + 15] + [result[f]["issued"] + max_age for f in selected])
    a.check_guard()
    need(stamp <= int(time.time()) < expiry)
    body = _body(ctx, m, record, leaf, stamp, expiry, verdict)
    need(wire(body) == a.wire(body))
    signed = dict(Body=body, Signature=a.ass.sign(DOMAIN + wire(body)).hex())
    trust = dict(ref, Binding=record["Binding"], Node=ctx["Node"], UID=ctx["UID"],
                 Cgroup=ctx["Cgroup"], Decision=ctx["Decision"], Policy=ctx["Policy"],
                 Generation=ctx["Generation"], Challenge=nonce, Recipient=recipient_sha256)
    _save(w/"permit", signed)
    _save(w/"tpm", trust)
    return trust, signed


def _valid_until(verdict, max_age):
    need(all(verdict[f]["State"] == "valid" for f in ("VM", "GPU")))
    return min(verdict[f]["Issued"] + max_age for f in ("VM", "GPU"))


def _check_envelope(a, signed, now):
    need(set(signed) == {"Body", "Signature"})
    b = signed["Body"]
    a.ass.public_key().verify(bytes.fromhex(signed["Signature"]), DOMAIN + wire(b))
    need(0 < b["Issued"] <= now < b["Expires"] <= b["Issued"]+15)
    return b


def install(live_gate, *, pins, omit=None, max_age=50):
    """Install scoped P1 callbacks before Cycle.enroll(). Return an undo callback.

    Run one external acquisition at a time in this interpreter. Always call
    cycle.restore() first, then undo(). The caller must branch to a denial
    observer before cycle.bind() for all four negative hardware cases.
    """
    need(omit in (None, "vm", "gpu") and type(max_age) is int and 0 < max_age <= 50)
    old_install, old_gate = live_gate.install_recipient, live_gate.Gate
    need(live_gate.ASSIGNMENT == ASSIGNMENT and not getattr(old_gate, "_p1", False))
    state = {}

    class OwnerGate(old_gate):
        _p1 = True

        def _platform(self, sub):
            need(omit is None)
            super()._platform(sub)
            sub = Path(sub).absolute()
            expected = obj(sub/"expected")
            ctx = expected["Verifier"]["Session"]
            issued = expected["Issued"]
            metadata = obj(sub/"challenge-v1")
            need(metadata["session"] == ctx and challenge(ctx) == metadata["challenge"])
            manifest = obj(sub/"presentation-manifest")
            need(manifest["omitted"] is None and manifest["presented"] == manifest["source"])
            need(set(manifest["presented"]) == set(FAMILIES))
            submitted = _submitted(sub/"presentation", manifest["presented"])
            now = int(time.time())
            checked = _assessment(submitted, pins, ctx, issued, metadata["started"], now, max_age)
            need(checked == obj(sub/"component-assessment"))
            verdict = permit_verdict(checked, ctx)
            deadline = _valid_until(verdict, max_age)
            need(now < deadline and verdict["Recipient"] == self.ctx["Recipient"])
            signed = obj(sub/"permit")
            body = _check_envelope(self.a, signed, now)
            need(body == _body(ctx, self.mapping, obj(sub/"external"), self.pin["leaf"],
                               issued, min(issued+15, deadline), verdict))
            need(self.trust["Challenge"] == self.authority["Challenge"] and
                 self.trust["Recipient"] == self.ctx["Recipient"])
            state["current"] = self.observations = verdict

        def _permit(self, signed, now):
            b = _check_envelope(self.a, signed, now)
            need(b["Expires"] <= _valid_until(self.observations, max_age))
            need(b == dict(self.first["Body"], Issued=b["Issued"], Expires=b["Expires"],
                           OwnerVerdict=self.observations))
            need(b == _body(self.ctx, self.mapping, self.authority, self.pin["leaf"],
                            b["Issued"], b["Expires"], self.observations))

        def profile(self):
            with self.lock:
                profile = super().profile()
                expiry = _valid_until(self.observations, max_age)
                profile["Expires"] = min(profile["Expires"], expiry)
                need(int(time.time()) < profile["Expires"])
                return profile

    def install_recipient(assignment_control, recipient, uid, session, admit_module):
        need(not state and session == admit_module.session)
        need(live_gate.c2.load(recipient).key_size == 3072)
        recipient_id = live_gate.c2.delivery_id(recipient)
        old = assignment_control.attestation
        old_renew = admit_module.renew
        need(admit_module.attestation is old)

        def replacement(w, m, alloc, pin, trace):
            need(session == admit_module.session and m["UID"] == pin["leaf"]["UID"] == uid)
            return acquire(admit_module, w, m, alloc, pin, trace, recipient_id,
                           pins=pins, omit=omit, max_age=max_age)

        def renew(message, clock, issued_until, prior, now):
            need(omit is None and "current" in state)
            _check_envelope(admit_module, prior, now)
            current = state["current"]
            deadline = min(issued_until, _valid_until(current, max_age))
            # The signed admission evidence and T binding still refer to the
            # first challenge. The latest two digests cover fresh signed
            # nonces. They can only enter this closure through _platform.
            need(now < deadline)
            active = dict(message, Body=dict(message["Body"], OwnerVerdict=current))
            statement = old_renew(active, clock, deadline, prior, now)
            need(_check_envelope(admit_module, statement, now) ==
                 dict(active["Body"], Issued=now, Expires=min(deadline, now+15)))
            return statement

        state["active"] = True
        assignment_control.attestation = admit_module.attestation = replacement
        admit_module.renew = renew

        def restore():
            need(assignment_control.attestation is replacement and
                 admit_module.attestation is replacement and admit_module.renew is renew)
            assignment_control.attestation = admit_module.attestation = old
            admit_module.renew = old_renew
            state.clear()
        return restore

    live_gate.Gate = OwnerGate
    live_gate.install_recipient = install_recipient

    def undo():
        need(not state and live_gate.Gate is OwnerGate and live_gate.install_recipient is install_recipient)
        live_gate.install_recipient = old_install
        live_gate.Gate = old_gate
    return undo
