"""Read-only projection of an independently replayed P9 archive. No live calls."""
from pathlib import Path
import subprocess

from post_admission import EVENTS, HISTORY, REPORTS, context, validate
from owner import check, decode, read, sha, wire
from observations import project_verified
from observer.verify import verify as observer_verify
from lot import _verifier


def check_t(w, binary, path, receipt, anchor):
    import re
    check(sha(path.read_bytes()) == receipt["raw"], "T raw digest")
    issued, = [c["message"] for c in receipt["checks"] if c["name"] == "freshness-issued"]
    evaluated = int(re.fullmatch(r"issuedAt=[0-9]+ now=([0-9]+)", issued).group(1))
    received = receipt["received"]
    check(0 <= received-evaluated <= 1, "unexpected verification-to-storage interval")

    def decide(at):
        result = subprocess.run([binary, "-evidence-file", path, "-policy-file", w/"active",
            "-p256-public-hex", anchor["point"], "-trust-binding-sha256", anchor["enrollment"]["binding"],
            "-max-age","15s","-max-authorization-age","15s","-now-unix",str(at)],
            timeout=10, capture_output=True, check=True)
        parsed = decode(result.stdout)
        check(parsed["valid"] is True and parsed["checks"] and
              all(q["passed"] is True for q in parsed["checks"]), "report validation failed")
        return parsed

    parsed = decide(evaluated)
    check(wire(dict(parsed, raw=receipt["raw"], received=received)) == wire(receipt),
          "independent replay does not match the recorded receipt")
    stored = decide(received) if received != evaluated else parsed
    check(stored["authorized_and_compliant"] is parsed["authorized_and_compliant"] and
          [c["name"] for c in parsed["checks"]] == [c["name"] for c in stored["checks"]],
          "decision changed by receipt time")
    return evaluated, parsed["authorized_and_compliant"], stored["authorized_and_compliant"]


def kernel(w):
    result = read(w/"observer/result.json")
    verified = observer_verify(w/"observer", read(w/"observation"), read(w/"hook"))
    check(verified == read(w/"execution.json") and verified["expected_dispatch"], "observer replay")
    rows = [decode(s) for s in (w/"observer/events.jsonl").read_bytes().splitlines()]
    execs = [x for x in rows if x["kind"] == "exec"]
    check(len(execs) == verified["exec_count"], "observer records")
    start = verified["first_exec_ns"]
    last = execs[-1]["monotonic_ns"]
    bins = [0]*((last-start)//10**10+1)
    for entry in execs:
        bins[(entry["monotonic_ns"]-start)//10**10] += 1
    fields = ("complete","withdrawn","simulated","generated","recorded","dropped",
              "exec_count","start_ns","end_ns")
    return dict({key:result[key] for key in fields}, first_exec_ns=start, last_exec_ns=last,
                leader_exit_ns=verified["leader_exit_ns"],
                leader_runtime_ns=verified["leader_exit_ns"]-start,
                leader_execs=sum(e["pid"] == result["pid"] for e in execs),
                exit_count=sum(x["kind"] == "exit" for x in rows),
                after_first=len(execs)-1, distinct_exec_pids=len({x["pid"] for x in execs}),
                exec_10s_bins=bins)


def controller(folder):
    events = folder/"events.jsonl"
    check(sha(events.read_bytes()) == read(HISTORY/"P9-session.json")["originals_sha256"]["events.jsonl"],
          "session events")
    all_events = [decode(line) for line in events.read_bytes().splitlines()]
    def index(kind):
        i, = [i for i,e in enumerate(all_events) if e["event"] == kind and e.get("slot") == "P1-F-03"]
        return i
    block = all_events[index("reserved-model"):index("model-complete")+1]
    selected = [e for e in block if e["event"] in EVENTS]
    check(tuple(e["event"] for e in selected) == EVENTS, "case controller sequence")
    lot, = [e for e in selected if e["event"] == "lot"]
    check(lot["lot"] == 1 and lot["arm"] == "guard" and lot["reason"] == "grant",
          "controller delivery")
    return {e["event"]:e["at"] for e in selected}, lot["reason"]


def project(folder, binary):
    """Use after the original private P1 replay, with its pinned verifier."""
    plan, row, timing, anchor = context()
    folder = Path(folder).resolve()
    binary = _verifier(binary)
    evidence = folder/"P1-F-03.evidence.json"
    check(sha(evidence.read_bytes()) == row["evidence_sha256"] == timing["evidence_sha256"],
          "case commitment")
    record = read(evidence)
    w = folder/record["folder"]
    check(w.resolve().parent == folder and not w.is_symlink() and record["case"] == 3,
          "case scope")
    for name,h in record["files"].items():
        p = w/name
        check(not p.is_symlink() and p.resolve().is_relative_to(w) and sha(p.read_bytes()) == h,
              "archive mismatch")
    check(project_verified(w,plan,row,anchor["baseline"]) ==
          read(REPORTS/"preparation.json")["archived_controls"], "different historical control")
    trace = kernel(w)
    times, reason = controller(folder)
    enrollment = read(w/"e10-broker/enrollment.json")
    active = read(w/"active")
    stream, = [p for p in (w/"archive").iterdir() if p.is_dir() and not p.is_symlink()]
    files = sorted(stream.glob("*.published.json"))
    check([f.name for f in files] == [f"{i:020d}.published.json" for i in range(1,48)]
          and sorted(p.name for p in stream.glob("*.verified")) ==
          [f"{i:020d}.verified" for i in range(1,46)], "archive inventory")
    for p in files + list(stream.glob("*.verified")):
        check(str(p.relative_to(w)) in record["files"], "uncommitted report")
    leaf = read(w/"observer/result.json")["leaf"]
    reports = []
    first = read(files[0])["status"]
    for i,path in enumerate(files[:45],1):
        receipt = read(stream/f"{i:020d}.verified")
        evaluated, eligible, stored = check_t(w,binary,path,receipt,enrollment)
        t = read(path)["status"]
        check(t["evidenceSequence"] == i and t["decisionHash"] == row["decision_hash"]
              and t["policyHash"] == row["policy_hash"] and t["policyGeneration"] ==
              anchor["baseline"]["historical_generation"] and int(t["cgroupID"]) == leaf
              and t["podUID"] == active["spec"]["binding"]["podUID"] and
              t["trustBinding"] == enrollment["enrollment"]["binding"] and
              all(t[k] == first[k] for k in ("monitorID","monitorEpoch","hookSetDigest")),
              "T continuity")
        check(t["signature"]["issuedAt"] == t["lastHeartbeat"], "T timestamp")
        counters = t["behavior"]
        reports.append(dict(sequence=i, valid=receipt["valid"], report_sha256=receipt["raw"],
             payload_digest=t["signature"]["payloadDigest"], previous_digest=t.get("previousEvidenceDigest"),
             issued_utc=t["signature"]["issuedAt"], received_s=receipt["received"],
             evaluated_s=evaluated, eligible_at_storage=stored,
             age_s=receipt["freshness_seconds"], last_authorization_sync_utc=t["lastAuthorizationSync"],
             state=t["authorizationState"], conformance=t["conformance"],
             authorized_and_compliant=eligible, exec_allowed=counters.get("execAllowed",0),
             exec_denied=counters.get("execDenied",0), loss_unknown=t.get("lossUnknown",False),
             dropped=t.get("eventsDroppedSinceLastEvidence",0)))
    r = read(w/"guarded-lot-verified")
    q = read(w/"transaction/receipt-review")
    tip = read(w/"transaction/begin-01")
    check(all(q[k] == r[k] for k in q) and r["report_sequence"] == tip["tip"] and
          r["report_sha256"] == tip["sha"] and tip["row"] == {"arm":"guard","lot":1},
          "guarded batch continuity")
    lot = dict(report_sequence=tip["tip"], report_sha256=tip["sha"], begin_utc_ns=tip["utc_ns"],
               reason=reason, guarded_deliveries=r["guarded_deliveries"],
               inference_outputs=r["classifications"],outputs_sha256=r["outputs_sha256"])
    fence = read(w/"result-boundary.json")
    check(fence["valid"] is fence["authorized_and_compliant"] is True and
          fence["result_sha256"] == r["result_sha256"] == sha((w/"result").read_bytes()) and
          fence["uid"] == first["podUID"] and fence["leaf"] == first["cgroupID"] and
          fence["decision"] == first["decisionHash"] and fence["policy"] == first["policyHash"]
          and fence["generation"] == first["policyGeneration"] and
          read(w/"result-api-before")["status"] == read(files[fence["high_water"]-1])["status"],
          "result continuity")
    result = dict(report_sequence=fence["sequence"],previous_sequence=fence["high_water"],
                  report_sha256=fence["report_sha256"])
    data = dict(context=anchor, reports=reports, published_sequences_without_receipt=[46,47],
                controller_utc=times, lot=lot, result=result, revoked_utc=t["revokedAt"],
                observer=trace, counter_difference=reports[-1]["exec_allowed"]-trace["exec_count"])
    validate(data)
    return data
