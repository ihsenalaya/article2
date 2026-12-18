"""Detached D1 kernel/receiver evidence to network-review/v1.

No collector, communications, credential lookup, release, or result writer.
The caller supplies immutable bytes and independently authenticated commitments.
"""
from pathlib import Path
import hashlib
import importlib.util
import ipaddress
import re
import sys
from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
PROTO = HERE.parents[1]
APP = PROTO / "E10-live-20261218-D1/app"
VAR = APP / "variants"
REVIEW = PROTO / "E10-20261218-D12/network-next/review/check.py"
PINS = {
    REVIEW: "879efdffe335eabbb06d8b4f5a1908cc8e50701149c103119e66916c040f749a",
    VAR/"network_observation/observe.py": "23e6eb357d24eaa2969b5a45cd95d669b486e1248f0b9d215bc3497aa50ef923",
    VAR/"witness/collector.py": "27a48cd56f10deced30f10b51b4d885d6f1a318e415afcf6af05140f47e135ef",
    VAR/"integration/continuation.py": "36cbb46defdacb4dc807e8f274d1ad442dc5de82298b519614fedaed640f89d4",
    VAR/"negative_channel.py": "f0b9eb73df19be1878404021d52fb3f59a9a084c0cbaf9330dcd8b34f9413cda",
    APP/"e10_channel.py": "c042ff2b63d800197ec4f01fcc324fde88582fd79629a7ce66eb66d114eb2a50",
    APP/"e10_workload.py": "db4431ae0cbca8659d54f908c2bfe765e4f1544c6bca97c9f786b73c0dc9cc8f",
    APP/"witness_stimulus.py": "ea0d79705e5576696ea6b7a7719562fc297f16056eb71955e35b0a9c7f234614",
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def readers():
    # The archived observer imports adjacent modules by unqualified name.
    original, bytecode = sys.path[:], sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        for path, digest in PINS.items():
            require(not path.is_symlink() and sha(path.read_bytes()) == digest, "reader drift")
            if path.stem in sys.modules:
                require(Path(sys.modules[path.stem].__file__).resolve() == path, "reader collision")
        return (load("d1_detached", VAR/"network_observation/observe.py"),
                load("d1_attested", VAR/"witness/collector.py"),
                load("d1_review", REVIEW))
    finally:
        sys.path[:] = original
        sys.dont_write_bytecode = bytecode


o, sig, check = readers()
INPUTS = ("expected pod-record command reply guest-network before after "
          "plan kernel trace-begin trace-end agent mapping loss window").split()
ENTRY = "host_pid host_tid pid tid leaf generation port entry_ns verdict_ns return_ns retval decision mode"
GUEST = "pid tid begin_ns connect_end_ns connect_errno connect_timeout sent"
V1 = re.compile(r"E10_CONNECT_V1 ([1-9]\d*) ([1-9]\d*) ([1-9]\d*) ([1-9]\d*) ([01]) ([01]) "
                r"([0-9.]+) ([1-9]\d*)", re.ASCII)


def parse_v1(line):
    m = V1.fullmatch(line)
    require(m, "invalid E10_CONNECT_V1")
    ns, leaf, tgid, tid, mode, decision, ip, port = m.groups()
    require(str(ipaddress.IPv4Address(ip)) == ip and int(port) <= 65535, "endpoint")
    return dict(verdict_ns=check.number(int(ns)), leaf=check.number(int(leaf)),
                host_pid=check.number(int(tgid)), host_tid=check.number(int(tid)),
                mode=int(mode), decision=int(decision), ip=ip, port=int(port))


def pick(record, names):
    return {k: record[k] for k in names.split()}


def same(left, right, reason):
    require(sig.wire(left) == sig.wire(right), reason)


def normalize(log, record):
    """Adapt only complete V1 records to the historical S reader, in memory.

    Permit the A5 denial emitted for the *same* event as a single auxiliary
    log only when timestamp, leaf, process, and decision are an exact match.
    All other overlaps must still reach the historical ambiguity check.
    """
    parsed, lines, auxiliary = [], [], set()
    for line in log.splitlines():
        if "E10_CONNECT" not in line:
            lines.append(line)
            continue
        ev = parse_v1(line)
        parsed.append(ev)
    if not parsed:
        return log, "S"
    match = [ev for ev in parsed if all(ev[k] == record[k] for k in
             ("host_pid", "host_tid", "leaf", "verdict_ns"))]
    require(len(match) == 1, "missing or repeated V1")
    item, = match
    same(item, pick(record, "verdict_ns leaf host_pid host_tid mode decision ip port"), "V1 mismatch")
    for ev in parsed:
        aux = 'H0_DENY {verdict_ns} {leaf} {host_pid} 3 ""'.format(**ev)
        if ev["decision"] == 1 and aux in lines:
            require(lines.count(aux) == 1 and aux not in auxiliary, "duplicate A5")
            auxiliary.add(aux)
        lines.append(('msg="startup connect" tid={host_tid} pid={host_pid} leaf={leaf} '
                      'ns={verdict_ns} port={port} decision={decision} mode={mode}').format(**ev))
    return "\n".join(line for line in lines if line not in auxiliary), "E10_CONNECT_V1"


def identity(projection, ctx, pins, commit):
    check.fields(projection, "session uid container boot node gpu recipient decision_uid decision_hash "
                 "policy_hash binding_hash generation leaf host_pid")
    for field in ("generation", "leaf", "host_pid"):
        check.number(projection[field])
    for field in set(projection) - {"generation", "leaf", "host_pid"}:
        check.pin(projection[field])
    require(check.digest(projection) == check.pin(pins["subject"]), "subject")
    # C2 validates the native digest of the *decoded* recipient SPKI (DER).
    # D1 signed_attempt already verified the application with this same public key.
    require(projection["recipient"] == sha(o.w.un64(ctx["e10"]["recipient"])), "recipient")
    for key in ("session", "uid", "boot", "node", "gpu", "container"):
        raw = ctx["container_id"] if key == "container" else ctx[key]
        require(projection[key] == commit(key, raw), "identity")
    for key in ("generation", "leaf", "decision_hash", "policy_hash", "binding_hash"):
        same(projection[key], ctx[key], "binding")
    same(projection["host_pid"], ctx["pid"], "pid")
    require(projection["decision_uid"] != projection["uid"] and
            projection["decision_hash"] != projection["policy_hash"], "collision")


def mapping(frame, ctx, guest):
    # S stores host-to-namespace thread maps with stringified host TIDs.
    for side in ("before", "after"):
        snap = frame[side]
        for field in ("boot", "leaf", "pid"):
            same(snap[field], ctx[field], "identity drift")
        require(snap["container"] == ctx["container_id"], "container")
        threads = snap["ns"]
        require(type(threads) is dict and all(t.isascii() and t.isdecimal() and
                0 < int(t) and t == str(int(t)) and type(ns) is int and ns > 0
                for t, ns in threads.items()), "thread map")
        require(len(set(threads.values())) == len(threads) and
                threads[str(ctx["pid"])] == guest["tid"] == guest["pid"], "thread reuse")


def evidence(raw, pins, subject, commit):
    """Return no eligible network row if any source is missing or inconsistent.

    Keep an authenticated observation of receipt if later attribution fails.
    'commit' is the private exporter's stable, domain-separated redaction callback.
    """
    facts = dict(eligible=False, received=None, effect="indeterminate",
                 network=None, full_trial_verified=False, may_release=False)
    stage = "attempt"

    def get(label):
        data = raw[label]
        require(type(data) is bytes and 0 < len(data) <= 64 * 1024 * 1024 and
                sha(data) == check.pin(pins["raw"][label]), "archive pin")
        return data

    def obj(label):
        return o.parse(get(label))

    def redact(label, value):
        out = check.pin(commit(label, value))
        require(out != value, "unredacted")
        return out

    try:
        ctx = obj("expected")
        pub = check.pin(pins["command_public"])
        ctx_id = check.pin(pins["context_sha256"])
        command = o.w.readwire(get("command"))
        guest = o.signed_attempt(ctx, ctx_id, bytes.fromhex(pub), command, get("reply"))
        same(guest, obj("guest-network"), "different guest observation")
        identity(subject, ctx, pins, redact)
        stage = "receiver"
        profile = pins["witness"]
        wpub = check.pin(profile["public_hex"])
        check.pin(profile["placement_sha256"])
        require(profile["source"] == "external-cpu" and
                check.pin(profile["boot_sha256"]) != sha(ctx["boot"].encode()) and
                profile["address"] == guest["target"]["ipv4"] and
                check.number(profile["port"]) == guest["target"]["port"], "external receiver")
        before, after = obj("before"), obj("after")
        pos, seen = o.receiver(ctx, guest, obj("pod-record"), before, after,
                               bytes.fromhex(wpub), bytes.fromhex(pub))
        facts["received"] = seen["received"]
        if seen["received"]:
            facts["effect"] = "receiver_effect"
        require(seen.get("timing_scope") != "same-worker-CLOCK_MONOTONIC" and
                check.number(seen["intersite_error_ns"]) <= 50_000_000 and
                check.number(seen["local_error_ns"]) <= 2_000_000 and
                seen["complete"] is True and check.number(seen["lost"], 0) == 0,
                "receiver coverage")
        stage = "kernel_signature"
        plan, envelope, window = obj("plan"), obj("kernel"), obj("window")
        kpub = check.pin(pins["kernel_public"])
        require(plan["kernel_public"] == kpub and
                len({pub, wpub, kpub, check.pin(ctx["decision_key"])}) == 4, "signer")
        require(plan["boot"] == ctx["boot"] and plan["container_id"] == ctx["container_id"]
                and check.number(plan["host_pid"]) == ctx["pid"] and
                plan["gateway"] == profile["address"] and
                check.number(plan["port"]) == profile["port"], "assignment")
        # Only prior TQ1 projection into the worker domain is admissible here.
        require(window["clock"] == "CLOCK_MONOTONIC" and window["boot"] == ctx["boot"] and
                check.number(window["open_ns"]) <= guest["begin_ns"] < guest["end_ns"] <=
                check.number(window["close_ns"]), "unbounded worker window")
        same(window["intersite_error_ns"], seen["intersite_error_ns"], "TQ1")
        require(check.pin(window["listener_sha256"]) == sig.digest(seen["listener"]), "window")
        binding = after["body"]["binding"]
        producer = sig.validate_kernel(plan, binding, window, guest, envelope)
        same(seen["kernel"], producer["records"], "receiver and producer disagree")
        require(seen["kernel_signed_sha256"] == sig.digest(envelope) and
                producer["local_error_ns"] <= seen["local_error_ns"], "producer pin")
        stage = "raw_sources"
        actual = {"syscalls": sha(get("trace-end")), "hook": sha(get("agent")),
                  "mapping": sha(get("mapping")), "loss": sha(get("loss"))}
        same(producer["sources"], actual, "different raw data")
        first, last = obj("trace-begin"), obj("trace-end")
        require(check.number(first["start"]) <= producer["open_ns"] and
                producer["close_ns"] <= check.number(last["end"]), "trace coverage")
        losses = obj("loss")
        cpus = check.number(pins["cpus"])
        require(check.number(losses["cpus"]) == cpus and losses["boot"] == ctx["boot"] and
                losses["lossUnknown"] is False and
                check.number(losses["eventsDroppedSinceLastEvidence"], 0) == 0, "loss")
        mapping(obj("mapping"), ctx, guest)
        stage = "unique_join"
        record, = producer["records"]
        log, format_name = normalize(get("agent").decode("utf-8"), record)
        result = o.evaluate(ctx, guest, pos, seen, first, last, log, cpus)
        # Keep the source of a partial observation without treating it as a decision.
        if "agent" in result:
            facts["agent_source"] = format_name if result["agent"]["source"] == "S" else "A5"
        require(result["eligible_kernel_join"] and result["agent"]["source"] == "S", "join")
        stage = "projection"

        def control(item):
            return dict(pick(item, "port received authenticated"),
                        destination=redact("destination", item["address"]),
                        marker=redact("marker", item["marker"]),
                        listener=redact("listener", item["listener"]))

        hook = dict(pick(record, ENTRY), destination=redact("destination", record["ip"]),
                    candidates=len(producer["records"]), lost=producer["lost"])
        target = guest["target"]
        row = dict(pick(seen, "received complete lost local_error_ns intersite_error_ns"),
                   subject=pins["subject"], before=control(pos), after=control(seen["after"]),
                   port=target["port"], destination=redact("destination", target["ipv4"]),
                   listener=redact("listener", seen["listener"]), marker=redact("marker", seen["marker"]),
                   guest=pick(guest, GUEST), hook=hook)
        outcome = check.network(row, subject)
        require(outcome == result["effect"], "outcome drift")
        manifest = dict(reader_sha256=sha(Path(__file__).read_bytes()), subject=pins["subject"],
                        context_sha256=ctx_id, raw={name: sha(get(name)) for name in INPUTS},
                        command_public=pub, witness_profile_sha256=check.digest(profile),
                        kernel_public=kpub, cpus=cpus, projection_sha256=check.digest(row))
        facts.update(eligible=True, network=row, effect=outcome,
                     kernel_join=check.digest(manifest), private_manifest=manifest)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError,
            RecursionError, InvalidSignature):
        facts["incomplete_at"] = stage
    return facts
