"""One P1 attempt on the existing held OCI path. No infrastructure entry point.

The caller supplies the authorized controller module and its private trial
directory. Markers in the Pod are never used as permit authorities.
"""
import base64
import hashlib
import json
from pathlib import Path
import re
import shlex
import time

from observer.verify import check_identity, verify
from owner_audit import check_status, check_denial

DOMAIN = b"RuntimeGuard/owner-stop/v1\0"
ORIGINAL = "2ebf9639371a4e762b6f36932405c6074275770f7bcc17112ce9754c18857ee8"
REASONS = {4:"VMReferenceMismatch", 5:"GPUReferenceMismatch", 6:"GPUProofMissing", 7:"VMProofMissing"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def wire(x):
    return json.dumps(x, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def keep(path, data):
    with path.open("xb") as f:
        f.write(data if isinstance(data, bytes) else wire(data))


def handler(raw):
    """Generate an additional stop-only branch. Grant logic is byte-preserved."""
    marker = b"        if (root/'armed').is_file():break"
    need(sha(raw) == ORIGINAL and raw.count(marker) == 1, "unexpected guest handler")
    refusal = br'''        if (root/'owner-deny').is_file():
            stop=rt.parse(rt.trusted_file(root/'owner-deny'))
            b=stop['body']
            verifier=hook.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin['verifier_key']))
            verifier.verify(bytes.fromhex(stop['signature']),b'RuntimeGuard/owner-stop/v1\0'+hook.wire(b))
            rt.require(set(stop)=={'body','signature'} and b['action']=='DenyBeforeStart' and
                       b['session']==pin['session'] and b['uid']==pin['uid'] and pin['action']=='E10' and
                       hook.wire(b['observed'])==hook.wire(ob)==hook.wire(hook.observe(state)) and
                       type(b['issued']) is int and type(b['expires']) is int and
                       b['issued']<=time.time()<b['expires']<=min(pin['deadline'],b['issued']+15) and
                       all(rt.re.fullmatch('[a-f0-9]{64}',b[k]) for k in ('verdict','receipt')) and
                       not any((root/f).exists() for f in ('armed','oci-released','start-once')),
                       'invalid terminal denial')
            evidence=created(args,cid,record,pin)
            ack=dict(observed=ob,created=evidence,utc=time.time(),denial=stop,action='DeniedBeforeStart')
            with (root/'stopped.new').open('xb') as f:
                f.write(hook.wire(ack));f.flush();os.fsync(f.fileno())
            os.rename(root/'stopped.new',root/'owner-stopped')
            raise SystemExit(75)
'''
    out = raw.replace(marker, refusal + marker)
    compile(out, "handlerD3.py", "exec")
    return out


def _guest(a, w):
    uid = a.local(w/"pod-record")["uid"]
    need(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid), "unsafe UID")
    base = Path(a.path)
    need(base.parent == Path("/var/lib/runtimeguard-h0") and re.fullmatch(r"[a-z0-9-]+", base.name), "unbound session")
    return uid, str(base / uid)


def _await(name, loops):
    return ("for n in $(seq 1 " + str(loops) + "); do if test -f " + name +
            "; then cat " + name + "; exit 0; fi; sleep .05; done; exit 75")


def held(a, w, o, ob):
    """Called after the post-NVIDIA created-state check, before any permit."""
    a.check_guard()
    uid, root = _guest(a, w)
    hook = a.local(w/"hook")
    need(uid == o["UID"] and ob == hook["observed"] and o == a.local(w/"observation"), "wrong held identity")
    t = dict(PID=ob["pid"], LeafID=ob["leaf"], StartTicks=ob["process_start_ticks"])
    need(all(type(v) is int and v > 0 for v in t.values()), "invalid target")
    name = "rg-observer-" + uid
    folder = w/"observer"
    folder.mkdir(mode=0o700)
    keep(folder/"target.json", t)
    # D10 runs with BPF-protection disabled for subsequent program loads.
    # A load failure aborts before permit presentation. Never change host settings.
    command = shlex.join(["systemd-run", "--quiet", "--collect", "--unit="+name,
                          "--property=RuntimeMaxSec=620", str(a.path)+"/rg-observer",
                          "-seconds", "600", "-out", root+"/observer", "-pid", str(t["PID"]),
                          "-id", str(t["LeafID"]), "-ticks", str(t["StartTicks"])])
    raw = a.sh("cd "+root+";test ! -e observer;test ! -e armed;test ! -e oci-released;"+
               command+";"+_await("observer/ready.json", 95), timeout=7)
    keep(folder/"ready.json", raw)
    return check_identity(json.loads(raw), o, hook)


def _phase(a):
    case = a.p1_case()
    need(type(case) is int and 2 <= case <= 7, "unknown P1 case")
    return case


def _projection(a, w, record, pin, positive):
    """Wait for a *new*, authenticated verdict. An empty status is pending."""
    audit = a.au.gate.audit
    initial = a.local(w/"policy")
    permit = (w/"permit").read_bytes()
    statement = audit.load(permit)["Body"]
    enrolled = a.local(w/"verifier")["Session"]
    token = (w/"token").read_bytes()
    key = (a.d/"decision.pub").read_text().strip()
    uid = record["uid"]
    need(statement["Session"] == enrolled["ID"] == a.session and
         statement["Leaf"]["UID"] == enrolled["UID"] == pin["leaf"]["UID"] == uid,
         "wrong enrolled target")
    authority = a.pub(a.ass)
    states = w/"owner-states"
    states.mkdir(mode=0o700)
    for i in range(24):
        a.check_guard()
        need(time.time() < statement["Expires"], "expired permit waiting for P")
        data = a.kub("-n rg-h0 get runtimesecuritypolicies -o json", timeout=5)
        keep(states/("%02d.json" % i), data)
        p, = [v for v in audit.load(data)["items"] if v["spec"]["binding"]["podUID"] == uid]
        need(p["metadata"]["uid"] == initial["metadata"]["uid"]
             and p["metadata"]["generation"] == initial["metadata"]["generation"] == pin["leaf"]["Generation"]
             and p["spec"] == initial["spec"] and "deletionTimestamp" not in p["metadata"], "policy drift")
        s = p.get("status", {})
        conditions = [c for c in s.get("conditions", []) if c["type"] == "EnforcementReady"]
        if not positive:
            need(not s.get("appliedCgroupIDs") and not s.get("appliedPolicyGeneration") and
                 all(c["status"] != "True" for c in conditions), "unexpected map grant")
        if s.get("attestation"):
            status = check_status(audit, permit, authority, p, token, key, pin, time.time(), enrolled["Recipient"])
            need(status["allowed"] is positive, "unexpected owner decision")
            if positive:
                need(status["valid"] and status["reason"] == "Approved"
                     and a.au.gate.policy(p, record["node"], uid, pin["leaf"]["Cgroup"],
                                          p["spec"]["deviceAccess"]["allowedDevicePaths"])
                     == pin["leaf"]["Generation"], "not enforcement-ready")
            else:
                need(len(conditions) == 1 and conditions[0]["status"] == "False"
                     and conditions[0]["observedGeneration"] == pin["leaf"]["Generation"], "missing held state")
            keep(w/("active" if positive else "owner-refused"), p)
            return status
        time.sleep(.16)
    raise TimeoutError("agent did not publish an authenticated observation")


def verify_policy(a, w, record, pin):
    need(_phase(a) in (2, 3), "unplanned model release")
    return _projection(a, w, record, pin, True)


def _negative_envelope(a, w, cycle, o, trust, statement):
    b = statement["Body"]
    need(cycle.record["uid"] == o["UID"] and cycle.root == w/"transaction"
         and all(getattr(cycle, name) is None for name in ("live", "channel", "broker", "task")),
         "unexpected key service activation")
    need({f.name for f in cycle.root.iterdir()} == {"spec", "enrolled", "verifier-pub"},
         "unexpected transaction")
    need(statement == a.local(w/"permit") and trust == a.local(w/"tpm")
         and b["Session"] == a.session and b["Leaf"]["UID"] == o["UID"]
         and b["PID"] == o["PID"] and b["Container"] == o["ContainerID"] and
         b["Boot"] == o["Boot"] and b["Leaf"]["Cgroup"] == int(o["Cgroup"]) and
         b["Challenge"] == trust["Challenge"] and trust["Recipient"] == b["OwnerVerdict"]["Recipient"]
         and trust["KeyName"] == b["KeyName"], "changed owner envelope")


def _quarantine(a, snap, pins, o):
    agent, = snap["agent"]
    ctr, = agent["status"]["containerStatuses"]
    need(snap["ob"] == o and snap["hub"] is False and snap["mount"] == o["OCIConfigSHA256"]
         and agent["metadata"]["uid"] == pins["pod"] and ctr["containerID"] == pins["container"]
         and ctr["restartCount"] == 0 and ctr["ready"] and pins["boot"] == o["Boot"]
         and snap["btf"] and "bpf" in snap["lsms"] and {"lsm_exec", "lsm_file_open", "lsm_connect"} <= set(snap["hooks"])
         and a.verify_pending(snap["maps"], int(o["Cgroup"])), "unconfirmed quarantine")
    need(not snap.get("chain") or snap["chain"]["tip"]["status"].get("authorizationState") != "authorized",
         "unexpected authorized report")


def _agent_receipt(a, w, status, node, key_name):
    """Use the pre-enrolled public point even when the VM family is withheld."""
    for i in range(6):
        need(time.time() < status["validUntil"], "expired pending denial")
        raw = a.kub("-n aiops-system logs ds/h0-agent --tail=650", timeout=4)
        keep(w/("denial-collector-%d.log" % i), raw)
        for line in raw.splitlines():
            if not line.startswith(b"RG_OWNER_DENIAL_V1 "):
                continue
            receipt = line.split(b" ", 1)[1]
            decision = a.au.gate.audit.load(receipt)["Body"]
            if decision["Attestation"]["podUID"] != status["podUID"]:
                continue
            need(decision["Attestation"]["verdictSHA256"] == status["verdictSHA256"],
                 "different agent denial on this Pod")
            check_denial(receipt, status, a.p1_t_public, node, key_name, time.time())
            keep(w/"signed-denial.json", receipt)
            return receipt
        time.sleep(.1)
    raise TimeoutError("missing authenticated agent refusal")


def _stop(a, w, cycle, status, receipt):
    uid, root = _guest(a, w)
    hook = a.local(w/"hook")
    now = int(time.time())
    need(now < status["validUntil"], "terminal decision expired")
    msg = dict(action="DenyBeforeStart", uid=uid, session=a.session, observed=hook["observed"],
               verdict=status["verdictSHA256"], receipt=sha(receipt), issued=now,
               expires=min(status["validUntil"], now+12))
    signed = dict(body=msg, signature=cycle.public.sign(DOMAIN + wire(msg)).hex())
    keep(w/"terminal-request.json", signed)
    a.push(root, {"owner-deny":signed})
    raw = a.sh("cd "+root+";test ! -e armed;test ! -e oci-released;test ! -e start-once;"+
               _await("owner-stopped", 70), timeout=5)
    keep(w/"terminal-ack.json", raw)
    ack = a.au.gate.audit.load(raw)
    need(ack["observed"] == msg["observed"] and ack["denial"] == signed and
         ack["action"] == "DeniedBeforeStart" and msg["issued"] <= ack["utc"] < msg["expires"]
         and dict(ack["created"], utc=hook["after_nvidia"]["utc"]) == hook["after_nvidia"],
         "no attributable refusal at OCI")


def after_attestation(a, w, record, pins, trust, statement, cycle):
    """Terminal branch, invoked exclusively for the four negative cases."""
    case = _phase(a)
    need(case in REASONS, "unexpected negative branch")
    a.check_guard()
    o = a.local(w/"observation")
    _negative_envelope(a, w, cycle, o, trust, statement)
    _quarantine(a, a.snapshot(w, record, pins, "creating"), pins, o)
    a.push("/run/rg-h0-agent", {"tpm.json":trust, "permit.json":statement})
    status = _projection(a, w, record, a.local(w/"pin"), False)
    receipt = _agent_receipt(a, w, status, record["node"], trust["KeyName"])
    _quarantine(a, a.snapshot(w, record, pins, "creating"), pins, o)
    _negative_envelope(a, w, cycle, o, trust, statement)
    _stop(a, w, cycle, status, receipt)
    keep(w/"owner-boundary.json", dict(case=case, decision=status, recipient_prepared=True,
         delivery_channel_created=False, broker_created=False, keys_delivered=0,
         signed_denial_sha256=sha(receipt), stage="agent comparison and OCI stop"))
    need(status["reason"] == REASONS[case] and status["valid"] is (case in (4,5)),
         "unexpected refusal reason")
    return True


def finish(a, w):
    """After ordinary cleanup, verify observations through physical withdrawal."""
    uid, root = _guest(a, w)
    folder = w/"observer"
    need(folder.is_dir(), "observer not armed")
    code = """import base64,json,time
from pathlib import Path
w=Path('observer')
for i in range(90):
 if (w/'result.json').is_file(): break
 time.sleep(.05)
files={}
for name in ['ready.json','attached.json','result.json','events.jsonl']:
 p=w/name
 if p.is_file():files[name]=base64.b64encode(p.read_bytes()).decode()
print(json.dumps(dict(files=files,markers={name:Path(name).exists() for name in
 ('armed','oci-released','start-once','owner-deny','owner-stopped')})))"""
    response = a.sh("cd "+root+";python3 -IB -c "+shlex.quote(code), timeout=16)
    sample = a.au.gate.audit.load(response)
    keep(w/"markers.json", sample["markers"])
    for name in ("attached.json", "events.jsonl", "result.json", "ready.json"):
        if name not in sample["files"]:
            continue
        data = base64.b64decode(sample["files"][name], validate=True)
        if name == "ready.json":
            need((folder/name).read_bytes() == data, "observer substitution")
        else:
            keep(folder/name, data)
    need("ready.json" in sample["files"], "no observer readback")
    outcome = verify(folder, a.local(w/"observation"), a.local(w/"hook"))
    keep(w/"execution.json", outcome)
    negative = _phase(a) in REASONS
    markers = sample["markers"]
    need(all(markers[k] is (not negative) for k in ("armed", "oci-released", "start-once"))
         and all(markers[k] is negative for k in ("owner-deny", "owner-stopped")),
         "unexpected OCI transition")
    if negative:
        need(not (w/"owner-launch").exists() and not outcome["observed_successful_exec"] and (w/"owner-boundary.json").is_file()
             and not (w/"result").exists() and not (w/"result-boundary.json").exists(), "unexpected workload launch")
        need({p.name for p in (w/"transaction").iterdir()} == {"spec", "enrolled", "verifier-pub"},
             "unexpected delivery event")
        if getattr(a, "cycle", None) is not None:
            need(a.cycle.secret is False, "recipient not discarded")
    else:
        complete_exchange(w)
        need(outcome["expected_dispatch"], "missing first dispatch")
    return negative


finished = finish

# These artifacts stay in the private trial folder. Neither signing key nor
# any contents of the key-delivery channel are read by this recorder.
STAGES = ("prepare", "confirm", "acquire", "before-consumption", "after-consumption")


def capture(auth, w):
    """Observe this one Authority instance. All admission logic is upstream."""
    need(auth.i == 0 and not auth.closed and auth.raw == wire(auth.client), "late authority capture")
    folder = w/"owner-launch"
    folder.mkdir(mode=0o700)
    keep(folder/"host.json", auth.host)
    keep(folder/"client.json", auth.raw)
    read, reply = auth.read, auth.reply

    def snapshot(stage):
        need(auth.i < len(STAGES) and STAGES[auth.i] == stage, "unexpected authority stage")
        receipt = read(stage)
        keep(folder/(stage+".receipt.json"), receipt)
        return receipt

    def exchange(incoming):
        stage = STAGES[auth.i]
        keep(folder/(stage+".request.json"), incoming)
        result = reply(incoming)
        keep(folder/(stage+".reply.json"), result)
        return result

    auth.read, auth.reply = snapshot, exchange


def complete_exchange(w):
    names = {"host.json", "client.json"}
    names.update(s+"."+t+".json" for s in STAGES for t in ("receipt","request","reply"))
    need({f.name for f in (w/"owner-launch").iterdir() if f.is_file() and not f.is_symlink()} == names,
         "incomplete authority exchange")
