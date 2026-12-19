"""Private P1 boundary replay. No Kubernetes, device or network access.

Import the measured preflight module from the verified P1 stack as gate. Pass
independently pinned public keys, never keys learned from the replay itself.
This projection covers D -> P, the external assessment, the signed agent
refusal or the five authenticated admissions, and execution until withdrawal.
OPA, hardware-chain validation, T and delivery have separate replay routines.
"""
import re
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import attempt as api
from observer.verify import verify as execution
from owner_audit import check_status, check_denial

OCI = b"RuntimeGuard/H100/OCI/v1\0"
LIVE = b"RuntimeGuard/H0/live/v1\0"


def _signed(x, key, domain):
    api.need(set(x) == {"body", "signature"}, "unexpected signed structure")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        bytes.fromhex(x["signature"]), domain + api.wire(x["body"]))
    return x["body"]


def _authority(w, gate, read, keys, ob, pin, raw, token, body):
    """Authenticate and correlate the two OCI and three in-container messages."""
    api.complete_exchange(w)

    def src(name):
        return read("owner-launch/" + name + ".json")

    host, client = src("host"), src("client")
    ctx, leaf = client["context"], pin["leaf"]
    api.need(all(host[k] == v for k, v in keys.items()) and
             all(client[k] == keys[k] for k in ("assignment_key","verifier_key")) and
             ctx["decision_key"] == keys["decision_key"] and ctx["admission"] == pin and
             host["uid"] == ctx["uid"] == leaf["UID"] and host["session"] == ctx["session"] == body["Session"]
             and client["action"] == host["action"] == "E10" and
             host["deadline"] == ctx["deadline"] == body["Expires"]
             and host["process_start_ticks"] == ob["process_start_ticks"] and
             ctx["process_start_ns"] == ob["process_start_ticks"] * 10**9 // host["clk_tck"]
             and all(ctx[k] == ob[k] for k in ("pid","leaf","container_id","boot")), "authority pins")
    clock, seen, first, last = body["Issued"], set(), None, None
    for i, stage in enumerate(api.STAGES):
        incoming, receipt, reply = [src(stage+"."+suffix) for suffix in ("request","receipt","reply")]
        hook = i < 2
        q = incoming if hook else incoming["request"]
        b = _signed(reply, keys["release_key"] if hook else keys["verifier_key"], OCI if hook else LIVE)
        p = receipt["body"]
        api.need(q["stage"] == stage and q["session"] == ctx["session"] and incoming["observed"] == ob
                 and api.wire(b["request"]) == api.wire(q) and type(b["issued"]) is int
                 and clock <= b["issued"] < b["expires"] <= min(ctx["deadline"], b["issued"]+(15 if hook else 5))
                 and b["issued"]-5 < p["issued"] <= b["issued"] and p["owner_permit"].encode() == raw
                 and p["token"].encode() == token and p["owner_authority"] == keys["assignment_key"]
                 and all(p[k] is True for k in ("immutable_model","native_hooks","observed_oci_peer")),
                 "unrelated or expired authority exchange")
        gate.validate(receipt, keys["verifier_key"], ctx, b["issued"], "E10")
        clock = b["issued"]
        if first is None:
            first = clock
        if hook:
            ref = dict(uid=leaf["UID"],generation=leaf["Generation"],tpm_binding=body["Binding"],
                       decision=body["Decision"],policy=body["Policy"],evidence=body["Evidence"],
                       assignment=leaf["AssignmentSHA256"],model=leaf["ModelDigest"],
                       image=leaf["ImageDigest"].split("@sha256:")[1],permit_sha256=api.sha(raw))
            if i == 0:
                nonce, binding = q["nonce"], b["binding"]
            api.need(q["nonce"] == nonce and re.fullmatch("[a-f0-9]{64}", nonce)
                     and q["previous"] == last and b["nonce_consumed"] is bool(i)
                     and re.fullmatch("[a-f0-9]{64}", binding["maps"])
                     and binding == b["binding"] == dict(ref,maps=binding["maps"])
                     and b["action"] == "E10" and b["decision_key"] == keys["decision_key"]
                     and b["assignment_key"] == keys["assignment_key"] and
                     all(b[k] is True for k in ("provisional_deny","signed_d","verified_p","effective_enforce",
                         "map_readback","agent_live","tpm_certified","assignment_verified","protected_shutdown",
                         "immutable_model","cc_on","attestation_fresh","no_loss","native_hooks")), "OCI grant")
        else:
            api.need(q["action"] == "E10" and q["context_sha256"] == api.sha(api.wire(client))
                     and re.fullmatch("[a-f0-9]{64}",q["challenge"]) and q["challenge"] not in seen,
                     "unbound live request")
            seen.add(q["challenge"])
            if i == 2:
                proof = api.sha(api.wire(receipt))
                api.need(b["reserved_by_external_ledger"] is True and b["receipt"] == receipt, "missing reservation")
            else:
                api.need(b["receipt_sha256"] == proof and b["observed_oci_peer"] is True
                         and b["external_nonce_consumed"] is (i == 4) and b["facts"]["context"] == ctx
                         and all(b["facts"][k] is True for k in ("agent_live","policy_effective",
                             "hardware_verified","shutdown_protected","read_only_model_verified")),
                         "stale confirmation")
        last = api.sha(api.wire(reply))
    return first, clock


def _denial(w, read, keys, status, p, case, hook, point, t_name, node):
    api.need(not (w/"owner-launch").exists() and
             not any((w/f).exists() for f in ("result","result-boundary.json","e10-broker")) and
             {f.name for f in (w/"transaction").iterdir()} == {"spec","enrolled","verifier-pub"},
             "unexpected delivery or launch activity")
    state = p["status"]
    ready, = [c for c in state["conditions"] if c["type"]=="EnforcementReady"]
    api.need(ready["status"] == "False" and ready["observedGeneration"] == status["generation"]
             and not state.get("appliedCgroupIDs") and not state.get("appliedPolicyGeneration"),
             "unexpected application of grant")
    request, ack = read("terminal-request.json"), read("terminal-ack.json")
    msg = _signed(request, keys["verifier_key"], api.DOMAIN)
    raw = (w/"signed-denial.json").read_bytes()
    signature = check_denial(raw,status,point,node,t_name,msg["issued"])
    expected = dict(case=case,decision=status,recipient_prepared=True,delivery_channel_created=False,
                     broker_created=False,keys_delivered=0,signed_denial_sha256=api.sha(raw),
                     stage="agent comparison and OCI stop")
    api.need(msg == dict(action="DenyBeforeStart", uid=status["podUID"], session=status["session"],
                         observed=hook["observed"], verdict=status["verdictSHA256"], receipt=api.sha(raw),
                         issued=msg["issued"], expires=min(status["validUntil"],msg["issued"]+12))
             and type(msg["issued"]) is int and msg["issued"] <= ack["utc"] < msg["expires"]
             and ack["denial"] == request and ack["observed"] == hook["observed"]
             and ack["action"] == "DeniedBeforeStart"
             and dict(ack["created"],utc=hook["after_nvidia"]["utc"]) == hook["after_nvidia"]
             and api.wire(read("owner-boundary.json")) == api.wire(expected), "unconfirmed OCI stop")
    return signature["Issued"], ack["utc"]


def _override(snapshot, leaf):
    """Read the exact per-leaf configuration. Never infer it from status."""
    def n(v):
        return int(v, 0) if isinstance(v,str) else int(v)

    def decode(v):
        return bytes(n(x) for x in v)

    rows = []
    fields = ("enforcement_mode","exec_default_allow","file_default_allow","net_default_allow",
              "device_default_allow","benchmark_mode","deny_override")
    for record in snapshot["maps"]["cgroup_configs"]:
        row = record.get("formatted",record)
        k,v = row["key"],row["value"]
        target = n(k) if type(k) in (str,int) else int.from_bytes(decode(k),"little")
        if target != leaf:
            continue
        vector = [n(v[k]) for k in fields] if isinstance(v,dict) else list(decode(v)[:7])
        if "formatted" in record and isinstance(record.get("value"),list):
            api.need(vector == list(decode(record["value"])[:7])
                     and target == int.from_bytes(decode(record["key"]),"little"), "formatted map drift")
        rows.append(vector)
    entry, = rows
    api.need(entry[:6] == [1,0,0,0,0,0] and entry[6] in (0,1), "inactive enforcement")
    return entry[6]


def _maps(w,read,negative,o,p):
    samples = sorted(f.name for f in w.glob("sample-*") if re.fullmatch(r"sample-\d+",f.name))
    snapshots = []
    for name in samples:
        specimen = read(name)
        if "maps" not in specimen:
            continue
        snapshots.append(specimen)
        # Later snapshots can cover perfectly legitimate renewal and
        # retirement transitions. Look only at the two launch readbacks.
        if len(snapshots)==2:
            break
    before, after = snapshots
    anchors = []
    for snap in snapshots:
        operator, = snap["agent"]
        ctr, = operator["status"]["containerStatuses"]
        anchors.append((operator["metadata"]["uid"],ctr["containerID"]))
        api.need(snap["ob"]==o and snap["hub"] is False and snap["mount"]==o["OCIConfigSHA256"]
                 and snap["btf"] and "bpf" in snap["lsms"] and ctr["ready"] and ctr["restartCount"]==0
                 and {"lsm_exec","lsm_file_open","lsm_connect"} <= set(snap["hooks"]), "host or agent drift")
    api.need(anchors[0]==anchors[1] and _override(before,int(o["Cgroup"]))==1, "quarantine not observed")
    if negative:
        policy, = after["policies"]
        api.need(_override(after,int(o["Cgroup"]))==1 and policy["spec"]==p["spec"]
                 and policy["metadata"]["uid"]==p["metadata"]["uid"]
                 and policy["status"]["attestation"]==p["status"]["attestation"],
                 "missing post-refusal quarantine")
        return "quarantined before and after refusal"
    expected=read("owner-launch/prepare.reply.json")["body"]["binding"]["maps"]
    # Reconciliation can emit several pre-T samples. Match the first
    # authority's map digest to the corresponding signed launch admission.
    for name in samples:
        snap = read(name)
        m = snap.get("maps")
        if not m or snap["hub"]:
            continue
        digest = api.sha(api.wire({k:sorted(v,key=api.wire) for k,v in m.items()}))
        if digest == expected and snap["ob"]==o and _override(snap,int(o["Cgroup"]))==0:
            return "quarantine then active maps committed by OCI"
    raise ValueError("no pre-release map readback matching signed commitment")


def verify(w, case, gate, *, decision_key, assignment_key, verifier_key, release_key, t_public, t_name, agent_image):
    """Validate an archived P1 trial against keys supplied by the coordinator."""
    api.need(type(case) is int and 2 <= case <= 7, "unexpected case")
    keys = dict(decision_key=decision_key,assignment_key=assignment_key,
                verifier_key=verifier_key,release_key=release_key)
    api.need(len(set(keys.values())) == 4 and all(re.fullmatch("[a-f0-9]{64}",v) for v in keys.values()),
             "key separation")
    w = Path(w)
    negative = case in api.REASONS
    artifacts = {}

    def fetch(name):
        path = w/name
        api.need(path.resolve() == w.resolve()/name, "aliased artifact")
        data = path.read_bytes()
        value = api.sha(data)
        api.need(artifacts.setdefault(name,value) == value, "archive changed during replay")
        return data

    def read(name):
        return gate.audit.load(fetch(name))

    o, hook, pin = read("observation"),read("hook"),read("pin")
    rec, ctx, initial = read("pod-record"),read("verifier")["Session"],read("policy")
    p = read("owner-refused" if negative else "active")
    leaf, meta = pin["leaf"],p["metadata"]
    token, raw, trust = fetch("token"),fetch("permit"),read("tpm")
    b = gate.audit.load(raw)["Body"]
    api.need(pin["agent"] == agent_image and rec["uid"] == leaf["UID"] == o["UID"] == ctx["UID"]
             and rec["pod"] == pin["target"]["name"] and rec["node"] == leaf["Node"]
             and b["Session"] == ctx["ID"] and b["Container"] == o["ContainerID"]
             and b["Boot"] == o["Boot"] and b["PID"] == o["PID"] and leaf["Cgroup"] == int(o["Cgroup"])
             and b["Challenge"] == trust["Challenge"] and trust["Recipient"] == ctx["Recipient"]
             and b["KeyName"] == trust["KeyName"] == t_name
             and meta["uid"] == initial["metadata"]["uid"] and "deletionTimestamp" not in meta
             and meta["generation"] == initial["metadata"]["generation"] == leaf["Generation"]
             and api.wire(p["spec"]) == api.wire(initial["spec"]), "workload or attestation drift")
    if negative:
        now = read("terminal-request.json")["body"]["issued"]
        fetch("signed-denial.json")
    else:
        now = read("owner-launch/prepare.reply.json")["body"]["issued"]
    status = check_status(gate.audit,raw,assignment_key,p,token,decision_key,pin,now,ctx["Recipient"])
    owner = p["spec"]["ownerRequirements"]
    api.need(status["allowed"] is (not negative) and status["valid"] is (case < 6)
             and status["reason"] == api.REASONS.get(case,"Approved")
             and owner["profile"] == ("control" if case==2 else "enriched"), "unexpected owner verdict")
    if negative:
        first,last = _denial(w,read,keys,status,p,case,hook,t_public,t_name,rec["node"])
        api.need(first >= b["Issued"], "denial before signed verdict")
    else:
        api.need(gate.policy(p,rec["node"],rec["uid"],leaf["Cgroup"],p["spec"]["deviceAccess"]["allowedDevicePaths"])
                 == leaf["Generation"], "missing effective enforcement")
        first,last = _authority(w,gate,read,keys,hook["observed"],pin,raw,token,b)
    kernel = _maps(w,read,negative,o,p)
    markers, outcome = read("markers.json"),execution(w/"observer",o,hook)
    api.need(api.wire(read("execution.json")) == api.wire(outcome)
             and all(markers[k] is (not negative) for k in ("armed","oci-released","start-once"))
             and all(markers[k] is negative for k in ("owner-deny","owner-stopped"))
             and outcome["observed_successful_exec"] is (not negative)
             and (negative or outcome["expected_dispatch"]), "execution evidence mismatch")
    artifacts.update({"observer/"+k:v for k,v in outcome["files"].items()})
    return dict(case=case,kernel=kernel,profile=owner["profile"],opa_decision_id=owner["opaDecisionID"],
                decision_hash=status["decisionHash"],policy_hash=status["policyHash"],
                verdict_sha256=status["verdictSHA256"],allowed=status["allowed"],valid=status["valid"],
                reason=status["reason"],vm=status["vm"],gpu=status["gpu"],
                stage="agent comparison and OCI stop" if negative else "five authenticated admissions",
                exec_observed=outcome["observed_successful_exec"],first_exec_ns=outcome["first_exec_ns"],
                leader_exit_ns=outcome["leader_exit_ns"],observer_dropped=outcome["dropped"],
                observer_records=outcome["records"],markers=markers,first_utc=first,last_utc=last,
                keys_delivered=0 if negative else None,artifacts=artifacts)
