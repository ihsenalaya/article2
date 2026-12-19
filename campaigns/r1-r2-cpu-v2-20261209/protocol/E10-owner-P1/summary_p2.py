"""Public consistency checks for the six R2.14 hardware summaries, cases 2-7.

project(review) reduces one private replay_unit result to an allowlisted row.
verify(rows) accepts reviews or the reduced rows, and returns a public summary.
verify(summary) also checks the aggregate. Use complete=False for checkpoints.
Canonical commitments use SHA-256 over compact sorted ASCII JSON. This module
uses no keys or services. It can check public consistency, not authenticate
the origin of an observation. Verify private evidence separately.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
SCHEMA = "RuntimeGuard/R2.14/hardware-summary/v1"
CASES = tuple(range(2, 8))
REASONS = {2: "Approved", 3: "Approved", 4: "VMReferenceMismatch",
           5: "GPUReferenceMismatch", 6: "GPUProofMissing", 7: "VMProofMissing"}
LINK = "device evidence and privileged host attribution"
REGO = "0e95d0037149414f7d94f6b118e38f749b9da39f68242430595150ec3b0be06c"
WORKLOAD = "34004146bbe4aea1a54a8664ad4ae2feac4ab9141c5cc0d5987f2dcf286fceea"
STAGES = ("prepare", "confirm", "acquire", "before-consumption", "after-consumption")
COMMITMENTS = ("review_sha256 evidence_sha256 uid_sha256 challenge_sha256 decision_hash "
               "policy_hash verdict_sha256 control_files_sha256 table_files_sha256").split()


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _unique(items):
    need(len(dict(items)) == len(items), "duplicate object field")
    return dict(items)


def _finite(_):
    raise ValueError("nonfinite JSON value")


def load(raw):
    return json.loads(raw, object_pairs_hook=_unique, parse_constant=_finite)


def _wire(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(x):
    return _sha(_wire(x))


def _digest(h):
    need(type(h) is str and re.fullmatch("[a-f0-9]{64}", h), "invalid SHA-256")


def _fields(obj, names):
    need(type(obj) is dict and set(obj) == set(names.split()), "missing or extraneous fields")


def _number(value, expected):
    need(type(value) is int and value == expected, "inconsistent count")


def _workload():
    w = (HERE / "workload.json").read_bytes()
    need(_sha(w) == WORKLOAD and _sha((HERE / "launch.rego").read_bytes()) == REGO,
         "unrecognized workload or Rego bytes")
    return load(w)


def _rules(positive):
    rights = _workload()["rights"]
    return dict(exec_rules=len(rights["exec_policy_request"]["allowed_exec_paths"]) if positive else 0,
                file_rules=(len(rights["file_policy_request"]["allowed_file_paths"]) +
                            len(rights["gpu_access_request"]["allowed_device_paths"])) if positive else 0,
                net_rules=len(rights["network_policy_request"]["allowed_cidrs"]) if positive else 0)


def _component(value, present):
    if not present:
        _fields(value, "state")
        need(value["state"] == "absent", "missing proof cannot carry a measurement")
        return
    _fields(value, "state evidenceSHA256 referenceSHA256")
    need(value["state"] == "valid", "missing valid component")
    for field in ("evidenceSHA256", "referenceSHA256"):
        _digest(value[field])


def _artifacts(c, t, positive, w):
    common = {"pod-record", "observation", "hook", "pin", "policy", "tpm", "token", "permit",
              "verifier", "markers.json", "execution.json", "observer/attached.json",
              "observer/events.jsonl", "observer/ready.json", "observer/result.json"}
    active = "active" if positive else "owner-refused"
    common.add(active)
    launch = {"owner-launch/host.json", "owner-launch/client.json"}
    launch.update(f"owner-launch/{s}.{part}.json" for s in STAGES for part in ("request", "receipt", "reply"))
    stop = {"owner-boundary.json", "signed-denial.json", "terminal-request.json", "terminal-ack.json"}
    has = common | (launch if positive else stop)
    need(type(c) is dict and type(t) is dict and has <= c.keys() and
         not (stop if positive else launch).intersection(c), "incomplete boundary archive")
    required = {active, "observation", "map-pins", "removed-00.json", "removed-01.json"}
    if positive:
        required.add("owner-launch/prepare.reply.json")
    else:
        need(w["denial_sha256"] == c["signed-denial.json"], "unrelated denial receipt")
    need(required <= t.keys() and len([n for n in t if re.fullmatch(r"sample-\d+", n)]) >= 2,
         "missing table readbacks")
    for h in list(c.values()) + list(t.values()):
        _digest(h)
    need(all(c[k] == t[k] for k in c.keys() & t.keys()), "mixed archives")


def project(review):
    """Project a verified private replay. No original filenames or payloads are exported."""
    try:
        return _project(review)
    except (TypeError, KeyError, AttributeError, OverflowError) as exc:
        raise ValueError("malformed private review") from exc


def _project(x):
    n = x["case"]
    need(type(n) is int and n in CASES and x["physical_link"] == LINK, "wrong case or attribution")
    c, t, w = x["control"], x["table_check"], x["workload"]
    positive = n < 4
    _number(c["case"], n)
    need(c["opa_decision_id"] == x["opa"]["decision_id"], "different OPA decision")
    need(c["stage"] == ("five authenticated admissions" if positive else "agent comparison and OCI stop"),
         "wrong deciding stage")
    if "kernel" in c:
        need(c["kernel"] == ("quarantine then active maps committed by OCI" if positive
                            else "quarantined before and after refusal"), "wrong map disposition")
    markers = dict(armed=positive, **{"oci-released":positive, "start-once":positive,
                                    "owner-deny":not positive, "owner-stopped":not positive})
    need(_wire(c["markers"]) == _wire(markers), "unconfirmed OCI transition")
    first, last = c["first_utc"], c["last_utc"]
    need(type(first) is int and first > 0 and type(last) in (int,float) and math.isfinite(last)
         and first <= last, "invalid signed boundary time")
    need(type(c["leader_exit_ns"]) is int and c["leader_exit_ns"] > 0, "missing retirement")
    if positive:
        need(type(c["first_exec_ns"]) is int and 0 < c["first_exec_ns"] < c["leader_exit_ns"],
             "missing first execution")
    else:
        need(c["first_exec_ns"] is None, "execution during refusal")
    _number(c["keys_delivered"], int(positive))
    _artifacts(c["artifacts"], t["artifacts"], positive, w)
    row = {k:x[k] for k in ("case","attempt","evidence_sha256","uid_sha256","challenge_sha256","presented")}
    row.update({k:c[k] for k in ("profile","decision_hash","policy_hash","verdict_sha256","allowed","valid",
                                 "reason","vm","gpu","exec_observed","observer_records","observer_dropped")})
    row.update(opa=x["opa"], workload=w, review_sha256=digest(x),
               control_files_sha256=digest(c["artifacts"]), table_files_sha256=digest(t["artifacts"]),
               maps={k:t[k] for k in ("pre_override","post_override","before_sha256","after_sha256",
                                      "rule_counts","empty_reads")})
    _check_row(row)
    return load(_wire(row))


def _check_row(row):
    _fields(row, "case attempt profile allowed valid reason presented vm gpu exec_observed observer_records "
            "observer_dropped opa workload maps " + " ".join(COMMITMENTS))
    n = row["case"]
    need(type(n) is int and n in CASES and re.fullmatch(f"P1-F-{n:02d}-[0-9a-f]{{16}}",row["attempt"]),
         "wrong trial identifier")
    positive = n in (2,3)
    for k in COMMITMENTS:
        _digest(row[k])
    need(row["reason"] == REASONS[n] and row["valid"] is (n < 6) and
         row["allowed"] is positive and row["exec_observed"] is positive
         and row["profile"] == ("control" if n==2 else "enriched"), "unexpected effect or decision")
    presented = {6:["vm"],7:["gpu"]}.get(n,["gpu","vm"])
    need(row["presented"] == presented, "wrong submission")
    for family in ("vm","gpu"):
        _component(row[family], family in presented)
    opa = row["opa"]
    _fields(opa, "allow decision_id rego_revision rego_sha256 input_sha256 response_sha256")
    need(opa["allow"] is True and re.fullmatch("r-[a-f0-9]{32}",opa["decision_id"])
         and opa["rego_sha256"] == REGO, "OPA authorization not established")
    for k in ("rego_revision","input_sha256","response_sha256"):
        _digest(opa[k])
    _number(row["observer_dropped"],0)
    need(type(row["observer_records"]) is int and 1 + int(positive) <= row["observer_records"] <= 32768,
         "missing or impossible observer count")
    w = row["workload"]
    if positive:
        _fields(w,"key_releases inference_outputs outputs_sha256 t_sha256 cuda_nvml_assignment")
        need(w["cuda_nvml_assignment"] is True, "missing host-side device correspondence")
        _digest(w["outputs_sha256"])
        _digest(w["t_sha256"])
    else:
        _fields(w,"key_releases inference_outputs denial_sha256")
        _digest(w["denial_sha256"])
    _number(w["key_releases"],int(positive))
    _number(w["inference_outputs"],10 if positive else 0)
    t = row["maps"]
    _fields(t,"pre_override post_override before_sha256 after_sha256 rule_counts empty_reads")
    _number(t["pre_override"],1)
    _number(t["post_override"],int(not positive))
    _number(t["empty_reads"],2)
    _digest(t["before_sha256"])
    _digest(t["after_sha256"])
    need(_wire(t["rule_counts"]) == _wire(_rules(positive)), "unrecognized effective policy")
    if positive:
        need(t["before_sha256"] != t["after_sha256"], "absent map transition")


def _opa(row, refs):
    # Reconstruct the controller's owner data and OPA response commitments.
    # This proves consistency with these reference values, not their origin.
    n, opa = row["case"],row["opa"]
    requirements = dict(profile=row["profile"], require_vm=True, require_gpu=True, max_age_seconds=50)
    if n != 2:
        if len(refs) != 2:
            return False
        for code,field in ((4,"vm_pcr_sha256"),(5,"gpu_ueid_sha256")):
            v = refs[field]
            requirements[field] = _sha(("R2.14/alternative/v1/"+field+"/"+v).encode()) if n==code else v
    data = dict(subject="model-owner",workload=_workload(),constraints=requirements)
    revision = digest(dict(rego=REGO,data=data))
    response = dict(allow=True,decision_id=opa["decision_id"],policy_revision=revision,requirements=requirements)
    need(opa["rego_revision"]==revision and opa["response_sha256"]==digest(response),
         "OPA policy or response commitment mismatch")
    return True


def verify(rows, *, complete=True, refs=None):
    """Accept an iterable of whole reviews or public rows, or a full public summary.

    Optional independent reference hashes use vm_pcr_sha256 and gpu_ueid_sha256.
    Without them the check uses cross-attempt agreement of observed hashes.
    """
    try:
        return _verify(rows,complete,refs)
    except (TypeError, KeyError, AttributeError, OverflowError) as exc:
        raise ValueError("malformed summary") from exc


def _verify(rows, complete, refs):
    need(type(complete) is bool, "completion mode")
    source = rows if type(rows) is dict else None
    data = list(source["attempts"] if source is not None else rows)
    need(len(data)<=len(CASES), "too many attempts")
    raw = [type(r) is dict and "control" in r for r in data]
    need(not any(raw) or all(raw), "mixed review representations")
    public = [project(r) if private else load(_wire(r)) for r,private in zip(data,raw)]
    refs_checked = {}
    if refs is not None:
        _fields(refs,"vm_pcr_sha256 gpu_ueid_sha256")
        for value in refs.values():
            _digest(value)
        refs_checked.update(refs)
    used = set()
    for row in public:
        _check_row(row)
        values = [row["case"],row["attempt"],row["opa"]["decision_id"],row["opa"]["input_sha256"],
                  row["opa"]["response_sha256"], *[row[k] for k in COMMITMENTS]]
        w = row["workload"]
        values.append(w.get("denial_sha256",w.get("t_sha256")))
        for family,k in (("vm","vm_pcr_sha256"),("gpu","gpu_ueid_sha256")):
            comp = row[family]
            if comp["state"]=="valid":
                values.append(comp["evidenceSHA256"])
                value = comp["referenceSHA256"]
                need(refs_checked.setdefault(k,value)==value, "different observed reference")
        need(not used.intersection(values) and len(values)==len(set(values)), "reused identity or evidence")
        used.update(values)
    public.sort(key=lambda r:r["case"])
    observed = [r["case"] for r in public]
    missing = [c for c in CASES if c not in observed]
    checked = sum(_opa(r,refs_checked) for r in public)
    need(not complete or (not missing and checked==len(CASES)), "incomplete hardware coverage")
    counts = dict(opa_grants=len(public),starts=sum(r["exec_observed"] for r in public),
                  explicit_refusals=sum(not r["allowed"] for r in public),
                  valid_pairs=sum(r["valid"] for r in public),
                  key_releases=sum(r["workload"]["key_releases"] for r in public),
                  inference_outputs=sum(r["workload"]["inference_outputs"] for r in public),
                  cleaned=len(public),opa_responses_reconstructed=checked)
    out = dict(schema=SCHEMA,complete=not missing,expected_cases=list(CASES),observed_cases=observed,
               missing_cases=missing,counts=counts,attempts=public,physical_link=LINK,
               scope="Public consistency only. Private originals are needed for authentication, loss checks and inference.")
    if source is not None:
        need(_wire(source)==_wire(out), "summary differs from its rows")
    return out


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files",type=Path,nargs="+")
    cli.add_argument("--partial",action="store_true",help="Report missing cases without closing the series.")
    args=cli.parse_args()
    try:
        docs=[load(f.read_bytes()) for f in args.files]
        obj=docs[0] if len(docs)==1 and type(docs[0]) is dict and "schema" in docs[0] else docs
        print(json.dumps(verify(obj,complete=not args.partial),indent=2,sort_keys=True))
    except (ValueError,OSError) as exc:
        raise SystemExit("Hardware summary verification failed") from exc
