"""Read-only linkage between physical D3 sessions and D1 design coordinates.

The default mode checks the archived evidence. --public-only checks published
commitments and prefix consistency, without opening any private records.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import statistics

DESIGN = "7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c"
Q8_LINK = "318ff974808572cebe422446f07d83ba2295907a740df0af91d9d023f75065dd"
Q8_MANIFEST = "c72282261b0655e87386fba9e9d88ecf337a7de3cfd9b1a7f596fe2db0a6d902"
LIMIT = ("Record, receipt and hash linkage only. Cryptographic replay and enrollment "
         "checks require the archived source.")
FIXED = ("issuer_sha256", "image_sha256", "gpu_sha256", "stack_pin", "boot_sha256",
         "agent_sha256", "boot_label_sha256", "monitor_sha256", "reservation_sha256", "node_sha256")
FRESH = ("uid_sha256", "container_sha256", "session_sha256", "assignment_hash",
         "last_report_sha256", "recipient_sha256", "attestation_nonce_sha256",
         "enrollment_challenge_sha256", "binding_sha256", "enrollment_file_sha256",
         "decision_hash", "policy_hash", "chain_sha256", "cost_commitment_sha256")
TIMING = dict(controller="CLOCK_MONOTONIC", guest="CLOCK_MONOTONIC", unit="ns",
              interhost_subtraction=False, clock_resolution_ns=None, absolute_error_bound_ns=None,
              completion="controller release start through observation of the completed delivery task",
              release="controller broker call including recipient proof",
              classification="guest sequential classification per document")
LOTS = [dict(arm="guard", lot=i) for i in range(1, 11)]


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def number(n, low=1):
    return type(n) is int and low <= n < 2**63


def hex64(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def digest(s):
    need(s is not None and str(s).strip(), "missing identity")
    return sha(str(s).encode())


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    item = dict(pairs)
    need(len(item) == len(pairs), "duplicate JSON key")
    return item


def raw(path):
    need(path.is_file() and not path.is_symlink(), "missing or linked record")
    return path.read_bytes()


def get(path):
    return json.loads(raw(path), object_pairs_hook=unique)


def schedule():
    return [dict(engine="vllm", phase="functional", rows=LOTS,
                 uid_slot=f"D3-F-valid-{i:02}", parent=f"D1-F-valid-{i:02}",
                 previous_epoch=f"D1-Q8-valid-{i:02}") for i in range(1, 11)]


def frozen(series):
    f = get(series / "freeze.json")
    need(f["schema"] == "E10-D3-v1" and f["design_sha256"] == DESIGN
         and all(hex64(f[k]) for k in ("original_schedule_sha256", "boot_sha256", "decision_pin_sha256"))
         and wire(f["cycles"]) == wire(schedule()), "wrong D3 design, slots or ancestry")
    return f


def report_row(a, cycle, lot):
    fields = ("slot cycle position arm rep lot signature_verified valid authorized_and_compliant delivered "
              "decrypted consume_ns unwrap_decrypt_ns release_ns completion_ns documents")
    expected = dict(slot=f"D1-F-valid-{cycle:02}-L-{lot:02}", cycle=cycle, position=0,
                    arm="guard", rep=cycle, lot=lot)
    need(set(a) == set(fields.split()) and wire({k: a[k] for k in expected}) == wire(expected)
         and all(a[k] is True for k in ("valid", "authorized_and_compliant", "signature_verified",
                                        "decrypted", "delivered")), "positive receipt or coordinate")
    need(all(number(a[k]) for k in ("consume_ns", "unwrap_decrypt_ns", "release_ns", "completion_ns"))
         and a["release_ns"] <= a["completion_ns"] and len(a["documents"]) == 10, "receipt timing")
    for pos, x in enumerate(a["documents"], 1):
        need(set(x) == {"index", "input_tokens", "generated_tokens", "token_id", "elapsed_ns"}
             and all(number(v) for v in x.values()) and x["index"] == pos and x["generated_tokens"] == 1
             and x["input_tokens"] <= 4095 and 32 <= x["token_id"] <= 34, "document schema or order")
    need(a["unwrap_decrypt_ns"] + sum(x["elapsed_ns"] for x in a["documents"]) <= a["consume_ns"],
         "guest duration")


def receipts(series, count):
    need(number(count) and count <= 10, "D3 cycle count")
    rows, commits, hashes = [], [], []
    for i in range(1, count+1):
        folder = series / f"valid-{i:02}"
        files = ("arms.jsonl", "manifest.json", "statistics.json")
        need(folder.is_dir() and not folder.is_symlink()
             and {p.name for p in folder.iterdir()} == set(files) | {"SHA256SUMS"}, "missing or mixed prefix")
        sums = "".join(sha(raw(folder / k)) + "  " + k + "\n" for k in files).encode()
        need(sums == raw(folder / "SHA256SUMS"), "cost checksums")
        hashes.append(sha(sums))
        m = get(folder / "manifest.json")
        c = m["private_commitments"]
        need(isinstance(c, list) and len(c) == len(set(c)) == i and all(map(hex64, c))
             and commits == c[:-1], "reused or substituted commitment")
        expected = dict(schema="RuntimeGuard/E10/cost-public/v1", phase="valid", design_sha256=DESIGN,
                        private_commitments=c, timing=TIMING)
        need(raw(folder / "manifest.json") == wire(expected)+b"\n", "prefix manifest")
        commits = c
        body = raw(folder / "arms.jsonl")
        items = [json.loads(line) for line in body.splitlines()]
        need(len(items) == 10*i and body == b"".join(wire(a)+b"\n" for a in items)
             and wire(rows) == wire(items[:-10]), "changed history or incomplete cycle")
        rows = items
        for lot, a in enumerate(rows[-10:], 1):
            report_row(a, i, lot)
        expected = dict(phase="valid", scope="positive sessions only", complete_inventory=i == 10,
                        valid_sessions=i, target_valid_sessions=10, classifications=100*i,
                        classification_mean_ns=statistics.mean(x["elapsed_ns"] for a in rows for x in a["documents"]),
                        key_deliveries=10*i, hardware_qualification=False,
                        private_only="signed commands, recipient receipts, document identity and live policy evidence")
        need(raw(folder / "statistics.json") == wire(expected)+b"\n", "prefix inventory")
    return rows, commits, hashes


def exclude(cycles, q8):
    oldpath = q8 / "linkage.json"
    manifest = q8 / "valid-08" / "manifest.json"
    need(sha(raw(oldpath)) == Q8_LINK and sha(raw(manifest)) == Q8_MANIFEST, "changed Q8 pins")
    old = get(oldpath)
    need(old["cohort"] == "Q8" and len(old["cycles"]) == 8, "Q8 inventory")
    for key in FRESH:
        prior = (get(manifest)["private_commitments"] if key == "cost_commitment_sha256"
                 else [a[key] for a in old["cycles"]])
        need(set(prior).isdisjoint(a[key] for a in cycles), "Q8 overlap " + key)


def validate(result, freeze, commits, hashes, q8=None):
    cycles = result["cycles"]
    n = len(commits)
    need(result["schema"] == "E10-D3-linkage/v1" and result["cohort"] == "D3"
         and result["schedule_sha256"] == freeze["original_schedule_sha256"]
         and result["design_sha256"] == DESIGN and result["private_limit"] == LIMIT
         and len(cycles) == n == result["distinct_pods"] and result["distinct_lot_nonces"] == n*10,
         "wrong cohort or count")
    for j, r in enumerate(cycles):
        slot = freeze["cycles"][j]
        need(r["slot"] == slot["uid_slot"] and r["design"] == slot["parent"]
             and r["previous_epoch"] == slot["previous_epoch"] and r["boot_sha256"] == freeze["boot_sha256"]
             and r["issuer_sha256"] == freeze["decision_pin_sha256"]
             and r["cost_commitment_sha256"] == commits[j] and r["prefix_sha256"] == hashes[j],
             "wrong slot, authority or receipt binding")
        need(all(hex64(r[k]) for k in FIXED + FRESH) and number(r["leaf"]) and number(r["generation"])
             and number(r["reports"], 2) and number(r["verified_live"], 0)
             and number(r["verified_at_retirement"], 0)
             and r["reports"] == r["verified_live"] + r["verified_at_retirement"]
             and r["revoked"] is True and r["empty_reads"] == 2 and r["grants"] == 10
             and r["classified"] == 100, "identity or retirement totals")
    for key in FRESH + ("leaf",):
        need(len({r[key] for r in cycles}) == n, "reused " + key)
    for key in FIXED:
        need(len({r[key] for r in cycles}) == 1, "drift " + key)
    need(result["reports"] == sum(r["reports"] for r in cycles), "report total")
    if q8 is not None:
        exclude(cycles, q8)
    return result


def public(series, count, q8=None):
    f = frozen(series)
    _, commits, hashes = receipts(series, count)
    return validate(get(series / "linkage.json"), f, commits, hashes, q8)


def bind_receipts(w, ctx, end, cycle, rows, challenges):
    tx, broker = w / "transaction", w / "e10-broker"
    need(ctx["e10"]["schedule"] == LOTS and len(list(broker.glob("*.request"))) == 10,
         "broker coverage")
    tip = sha(wire([]))
    for j, a in enumerate(rows):
        req = get(broker / f"{j:03}.request")
        nonce = req["nonce"]
        need(req["session"] == ctx["session"] and req["arm"] == "guard"
             and number(req["sequence"]) and number(req["lot"]) and req["sequence"] == req["lot"] == j+1
             and nonce and nonce not in challenges, "lot order or nonce reuse")
        challenges.add(nonce)
        rec = get(tx / f"batch-{j+1:02}")
        env = get(broker / f"{j:03}.reply")
        result = rec["data"]
        need(result["id"] == sha(wire(req)) == env["reply"]["id"] and result["reason"] == "grant"
             and result["event"] == "batch" and env["reply"]["delivered"] is True
             and all(result[k] == req[k] for k in ("arm", "lot", "sequence"))
             and all(result[k] is True for k in ("valid", "authorized_and_compliant", "delivered", "decrypted"))
             and env["reply"]["verdict"]["signature_verified"] is True, "receipt binding")
        docs = [dict(index=i, **{k: doc[k] for k in ("input_tokens", "generated_tokens", "token_id", "elapsed_ns")})
                for i, doc in enumerate(result["outputs"], 1)]
        need(wire(docs) == wire(a["documents"]) and a["completion_ns"] == rec["spent_ns"]
             and a["release_ns"] == env["end_ns"] - env["start_ns"]
             and a["consume_ns"] == result["end_ns"] - result["begin_ns"]
             and a["unwrap_decrypt_ns"] == result["decrypt_end_ns"] - result["unwrap_start_ns"],
             "public receipt differs from physical batch")
        tip = sha(wire([tip, result]))
    need(end["tip"] == tip and wire(get(tx / "close")) ==
         wire(dict(event="closed", processed=10, chain=tip, refused=False)), "receipt chain")
    # D1 cost.py uses a newline only for the outer manifest commitment.
    return sha(wire(dict(cycle=cycle, context=sha(wire(ctx)), chain=tip, ready=get(tx / "ready"))) + b"\n")


def reports(w, ctx):
    history = get(w / "end-to-end")
    tips = sorted(w.glob("archive/*/*.published.json"))
    need(len(history) == len(tips) > 1, "report length")
    monitor = set()
    for seq, (path, entry) in enumerate(zip(tips, history), 1):
        t = get(path)["status"]
        need(entry["sequence"] == t["evidenceSequence"] == seq and entry["sha256"] == sha(raw(path))
             and entry["valid"] is True and type(entry["verified_live"]) is bool
             and t["authorizationState"] == entry["authorization"], "report chain")
        for a, b in (("decision_hash", "decisionHash"), ("policy_hash", "policyHash"), ("leaf", "cgroupID"),
                     ("uid", "podUID"), ("generation", "policyGeneration")):
            need(str(ctx[a]) == str(t[b]), "T " + a)
        monitor.add(digest(t["monitorID"]))
    need(len(monitor) == 1 and history[-1]["authorization"] == "revoked", "monitor or final authorization")
    for index in range(2):
        tab = get(w / f"removed-0{index}.json")
        need(tab == dict(file_rules=[], net_rules=[], exec_rules=[], cgroup_configs=[]), "retirement")
    return dict(monitor_sha256=monitor.pop(), chain_sha256=sha(raw(w / "end-to-end")),
                last_report_sha256=history[-1]["sha256"], reports=len(history),
                verified_live=sum(x["verified_live"] for x in history),
                verified_at_retirement=sum(not x["verified_live"] for x in history),
                revoked=True, empty_reads=2)


def enrollment(w, ctx):
    path = w / "e10-broker" / "enrollment.json"
    doc = get(path)
    en = doc["enrollment"]
    session = en["session"]
    need(doc["session"] == session["ID"] == ctx["session"] and en["binding"] == ctx["binding_hash"]
         and doc["recipient"] == ctx["e10"]["recipient"]
         and sha(base64.b64decode(doc["recipient"], validate=True)) == session["Recipient"], "enrollment")
    for a, b in (("UID", "uid"), ("Assignment", "assignment_hash"), ("Cgroup", "leaf"),
                 ("Decision", "decision_hash"), ("Policy", "policy_hash"), ("Generation", "generation"),
                 ("Node", "node"), ("GPU", "gpu")):
        need(str(session[a]) == str(ctx[b]), "enrollment " + a)
    return dict(session_sha256=sha(wire(en)), recipient_sha256=session["Recipient"],
                attestation_nonce_sha256=digest(session["Nonce"]),
                enrollment_challenge_sha256=digest(en["challenge"]), binding_sha256=en["binding"],
                enrollment_file_sha256=sha(raw(path)))


def cycle(wd, f, boot, j, rows, challenges):
    row = f["cycles"][j-1]
    slot = row["uid_slot"]
    spec = get(wd / slot)
    code = get(wd / (slot + ".rc"))
    need(all(wire(spec[k]) == wire(v) for k, v in row.items()) and type(code) is int and code == 0,
         "failed or incorrect reservation")
    end = get(wd / (slot + ".verified"))
    need(re.fullmatch(r"vllm-[a-zA-Z0-9._-]+", end["folder"]), "folder")
    w = wd / end["folder"]
    need(w.is_dir() and not w.is_symlink() and not (w / "error").exists(), "missing or held Pod")
    ctx = get(w / "transaction" / "expected")
    obs = get(w / "observation")
    uid = end["uid"]
    need(wire(get(w / "transaction" / "spec")) == wire(spec)
         and get(w / "pod-record")["uid"] == uid == ctx["uid"]
         and spec["boot"] == boot == ctx["boot"] and digest(boot) == f["boot_sha256"]
         and sha(bytes.fromhex(ctx["decision_key"])) == f["decision_pin_sha256"], "authority")
    need(end["lots"] == 10 and end["requests"] == 100
         and get(w / "corroborated")["cuda_nvml_assignment"] is True
         and get(w / "comparison.json")["numerical_controls"] == 4, "assignment")
    for a, b in (("boot", "Boot"), ("node", "Node"), ("gpu", "GPU"), ("container_id", "ContainerID"),
                 ("image", "Image"), ("pid", "PID"), ("leaf", "Cgroup"), ("uid", "UID")):
        need(str(ctx[a]) == str(obs[b]), "observation " + a)
    p = get(w / "active")
    need(type(obs["RestartCount"]) is int and obs["RestartCount"] == 0
         and p["spec"]["enforcementMode"] == "enforce"
         and p["metadata"]["generation"] == p["status"]["appliedPolicyGeneration"] == ctx["generation"]
         and str(ctx["leaf"]) in p["status"]["appliedCgroupIDs"]
         and [q["status"] for q in p["status"]["conditions"] if q["type"] == "EnforcementReady"] == ["True"],
         "enforcement")
    return dict(slot=slot, design=row["parent"], previous_epoch=row["previous_epoch"],
                uid_sha256=digest(uid), container_sha256=digest(ctx["container_id"]),
                boot_sha256=digest(boot), gpu_sha256=digest(ctx["gpu"]), image_sha256=digest(ctx["image"]),
                reservation_sha256=digest(spec["reservation"]), node_sha256=digest(ctx["node"]),
                stack_pin=ctx["stack_pin"], issuer_sha256=f["decision_pin_sha256"],
                agent_sha256=digest(ctx["agent_id"]), boot_label_sha256=digest(ctx["session"]),
                generation=ctx["generation"], leaf=ctx["leaf"], decision_hash=ctx["decision_hash"],
                policy_hash=ctx["policy_hash"], assignment_hash=ctx["assignment_hash"],
                grants=end["lots"], classified=end["requests"],
                cost_commitment_sha256=bind_receipts(w, ctx, end, j, rows, challenges),
                **enrollment(w, ctx), **reports(w, ctx))


def verify(wd, series, count, q8=None):
    f = frozen(series)
    path = wd / "d3-schedule.json"
    plan = get(path)
    need(sha(raw(path)) == f["original_schedule_sha256"] and wire(plan["rows"]) == wire(f["cycles"])
         and digest(plan["boot"]) == f["boot_sha256"], "private schedule drift")
    rows, commits, hashes = receipts(series, count)
    challenges = set()
    cycles = []
    for i in range(count):
        r = cycle(wd, f, plan["boot"], i+1, rows[10*i:10*i+10], challenges)
        r["prefix_sha256"] = hashes[i]
        cycles.append(r)
    result = dict(schema="E10-D3-linkage/v1", cohort="D3", cycles=cycles,
                  design_sha256=DESIGN, schedule_sha256=f["original_schedule_sha256"], private_limit=LIMIT,
                  reports=sum(r["reports"] for r in cycles), distinct_pods=count,
                  distinct_lot_nonces=len(challenges))
    return validate(result, f, commits, hashes, q8)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", nargs="?", type=Path)
    cli.add_argument("public_d3", type=Path)
    cli.add_argument("--public-only", action="store_true")
    cli.add_argument("--count", type=int, choices=range(1, 11), default=10)
    cli.add_argument("--exclude-q8", type=Path)
    args = cli.parse_args()
    if args.public_only != (args.archive is None):
        cli.error("Supply ARCHIVE D3_PUBLIC, or --public-only D3_PUBLIC")
    if args.public_only:
        check = public(args.public_d3, args.count, args.exclude_q8)
        print(json.dumps({k: check[k] for k in ("cohort", "distinct_pods", "reports")}, sort_keys=True))
    else:
        print(json.dumps(verify(args.archive, args.public_d3, args.count, args.exclude_q8), sort_keys=True, indent=2))
