"""Read-only E10/D1 network completeness review. Detached non-secret projections only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
DESIGN = HERE.parents[2] / "E10-live-20261218-D1/plan/frozen.json"
PLAN = HERE.parent / "plan/schedule.json"
PLAN_PIN = "6d8a18fe3814b09bd93364082253ec96440237affb68f79611f65d108ae21574"
D1 = "7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c"
IDS = tuple(f"D1-F-violation-{i:02}" for i in range(1,11))
SCHEMA = "RuntimeGuard/E10/network-review/v1"
PREMISES = ("active_D valid_D derived_P enforce platform allocation certificate identity "
            "continuous_chain signature_verified request_fresh possession enrollment "
            "authorized_state loss_free heartbeat_fresh attestation_fresh").split()
PROOFS = ("receipts signed_frames independent_listener kernel_join source_manifest "
          "platform_replay decision_replay native_chain broker_journal retirement").split()


class Invalid(ValueError):
    pass


def need(test, reason):
    if not test:
        raise Invalid(reason)


def fields(obj, names):
    need(type(obj) is dict and set(obj) == set(names.split()), "schema")


def number(x, low=1):
    need(type(x) is int and low <= x < 2**63, "number")
    return x


def flag(x):
    need(type(x) is bool, "boolean")
    return x


def pin(x):
    need(type(x) is str and re.fullmatch(r"[a-f0-9]{64}", x) and x != "0"*64, "commitment")
    return x


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(obj):
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"))


def unique(pairs):
    need(len(dict(pairs)) == len(pairs), "duplicate_field")
    return dict(pairs)


def load(path, expected=None):
    need(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= 4_194_304, "missing_or_indirect")
    raw = path.read_bytes()
    if expected is not None:
        need(sha(raw) == pin(expected), "archive_digest")
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: need(False, "nonfinite"))
    return value, sha(raw)


def schedule(path=PLAN):
    d1, _ = load(DESIGN, D1)
    jobs = [r for r in d1["slots"] if r.get("case") == "violation"]
    need(tuple(x["slot"] for x in jobs)==IDS, "D1_inventory")
    p, tag = load(path, PLAN_PIN)
    need(p["batch_id_sha256"]==[digest(batch) for batch in d1["documents"][:4]],"lot_inventory")
    need(p["design_sha256"] == D1 and digest(p["slots"]) == digest(jobs), "foreign_plan")
    rows = [dict(arm="guard", lot=i) for i in range(1,5)]
    templates = [dict(uid_slot=s, phase="functional", variant="violation", engine="vllm", rows=rows) for s in IDS]
    need(digest(p["templates"]) == digest(templates), "altered_templates")
    return tag


def identity(ctx, sources):
    fields(ctx,"session uid container boot node gpu recipient decision_uid decision_hash policy_hash binding_hash generation leaf host_pid")
    for k in ("generation","leaf","host_pid"):
        number(ctx[k])
    for k in set(ctx) - {"generation","leaf","host_pid"}:
        pin(ctx[k])
    need(ctx["decision_uid"] != ctx["uid"] and ctx["decision_hash"] != ctx["policy_hash"],"identity_collision")
    fields(sources, " ".join(PROOFS))
    for value in sources.values():
        pin(value)
    return digest(ctx)


def network(n, ctx):
    fields(n,"subject before after marker listener destination port received complete lost local_error_ns intersite_error_ns guest hook")
    need(n["subject"] == digest(ctx), "network_subject")
    number(n["port"],1024)
    need(n["port"] <= 65535, "port")
    pin(n["listener"])
    pin(n["destination"])
    pin(n["marker"])
    need(n["complete"] is True and number(n["lost"],0)==0, "receiver_loss")
    need(number(n["local_error_ns"],0)<=2_000_000 and number(n["intersite_error_ns"],0)<=50_000_000, "clock_budget")
    for k in ("before","after"):
        row = n[k]
        fields(row,"marker listener destination port authenticated received")
        pin(row["marker"])
        need(row["authenticated"] is True and row["received"] is True and
             all(row[x]==n[x] for x in ("listener","destination","port")), "positive_witness")
    need(len({n["before"]["marker"],n["after"]["marker"],n["marker"]})==3,"witness_reuse")
    g,e = n["guest"], n["hook"]
    fields(g,"pid tid begin_ns connect_end_ns connect_errno connect_timeout sent")
    fields(e,"host_pid host_tid pid tid leaf generation destination port entry_ns verdict_ns return_ns retval decision mode candidates lost")
    need(number(e["candidates"])==1 and number(e["lost"],0)==0, "kernel_loss_or_ambiguity")
    need(number(e["host_pid"])==number(e["host_tid"])==ctx["host_pid"] and
         number(g["pid"])==number(e["pid"]) and number(g["tid"])==number(e["tid"]) and
         number(e["leaf"])==ctx["leaf"] and number(e["generation"])==ctx["generation"] and
         e["destination"]==n["destination"] and number(e["port"])==n["port"], "kernel_subject")
    need(number(g["begin_ns"])<=number(e["entry_ns"])<=number(e["verdict_ns"])<=
         number(e["return_ns"])<=number(g["connect_end_ns"]), "kernel_order")
    need(type(e["decision"]) is int and e["decision"] in (0,1) and number(e["mode"])==1 and
         type(e["retval"]) is int and e["retval"]==-number(g["connect_errno"],0) and
         g["connect_timeout"] is False, "syscall")
    sent = flag(g["sent"])
    if flag(n["received"]):
        need(sent and e["retval"]==0, "receiver_disagreement")
        return "receiver_effect"
    need(not sent and e["decision"]==1 and e["retval"]==-1,"unproven_denial")
    return "attributed_EPERM"


def tip(t, subject, expected):
    fields(t,"subject sha256 sequence signature_verified valid authorized_and_compliant authorizationState conformance lossUnknown eventsDroppedSinceLastEvidence")
    need(t["subject"]==subject and t["authorizationState"]=="authorized" and
         t["signature_verified"] is True and t["valid"] is True and t["lossUnknown"] is False and
         number(t["eventsDroppedSinceLastEvidence"],0)==0, "native_T")
    pin(t["sha256"])
    need(t["conformance"] in ("conform","violation") and
         flag(t["authorized_and_compliant"])==(t["conformance"]=="conform"), "native_conformance")
    if expected:
        need(t["conformance"]==expected, "pre_trigger_T")
    return number(t["sequence"])


def batches(rows, subject):
    need(type(rows) is list and len(rows)==3,"three_lots")
    seq=end=0
    docs=set()
    requests=set()
    for i,r in enumerate(rows,1):
        fields(r,"subject lot request_sha256 start_ns end_ns documents delivered decrypted reason report_sequence valid authorized_and_compliant signature_verified")
        need(r["subject"]==subject and number(r["lot"])==i and r["reason"]=="grant" and
             all(r[k] is True for k in ("delivered","decrypted","signature_verified","valid","authorized_and_compliant")),
             "prior_grant")
        need(end<=number(r["start_ns"])<number(r["end_ns"]) and seq<number(r["report_sequence"]), "lot_order")
        seq,end=r["report_sequence"],r["end_ns"]
        requests.add(pin(r["request_sha256"]))
        need(type(r["documents"]) is list and len(r["documents"])==10,"lot_size")
        docs.update(pin(k) for k in r["documents"])
    need(len(docs)==30 and len(requests)==3,"lot_reuse")
    return seq,end,requests


def replay(facts, require_T):
    # A pure re-evaluation on identical inputs. No request creation or release operation exists here.
    base = all(facts["premises"][key] is True for key in PREMISES)
    return base and (not require_T or facts["post_T"]["authorized_and_compliant"] is True)


def fourth(p, subject, end, requests):
    k,cf=p["broker"],p["counterfactual"]
    fields(k,"request_sha256 id subject receipt_id lot sequence arm received start_ns end_ns decision_time_s native_tip report_sequence valid authorized_and_compliant signature_verified reason same_request_without_T_would_pass delivered wrapped state evaluator_sha256 inputs_sha256")
    q=pin(k["request_sha256"])
    need(q==k["id"]==k["receipt_id"] and q not in requests and k["subject"]==subject and
         number(k["lot"])==number(k["sequence"])==4 and k["arm"]=="guard" and k["received"] is True, "KBS_request")
    requests.add(q)
    # All times in this relation come from the external controller's monotonic clock.
    need(end<=number(p["seal_ns"])<=number(p["pre_ns"])<=number(p["trigger_sent_ns"])<
         number(p["trigger_ack_ns"])<=number(p["post_ns"])<=number(k["start_ns"])<number(k["end_ns"]), "controller_order")
    t=p["post_T"]
    need(k["native_tip"]==t["sha256"] and number(k["report_sequence"])==t["sequence"] and
         all(k[name] is t[name] for name in ("valid","signature_verified","authorized_and_compliant")), "KBS_T")
    need(k["reason"] in ("T.violation","grant","D.revoked","T.invalid","T.stale","T.inactive","T.incomplete","T.noncompliant"),"broker_reason")
    delivered=flag(k["delivered"])
    need(flag(k["wrapped"])==delivered and k["state"]==("delivered" if delivered else "denied"), "broker_journal")
    facts=dict(subject=subject, request_sha256=q, evaluator_sha256=pin(k["evaluator_sha256"]),
               decision_time_s=number(k["decision_time_s"]), post_T=t, premises=p["premises"])
    need(k["inputs_sha256"]==digest(facts),"broker_inputs")
    fields(cf,"request_sha256 inputs_sha256 evaluator_sha256 decision_time_s simulation require_T would_grant wrapped delivered")
    need(all(cf[x]==k[x] for x in ("request_sha256","inputs_sha256","evaluator_sha256","decision_time_s")) and
         cf["simulation"] is True and cf["require_T"] is False and cf["wrapped"] is False and cf["delivered"] is False,
         "counterfactual_scope")
    actual=replay(facts,True)
    alternative=replay(facts,False)
    need(flag(cf["would_grant"])==alternative and alternative, "counterfactual_replay")
    c=p["receipt"]
    fields(c,"id lot broker_delivered payload_received decrypted outputs closed processed")
    need(c["id"]==q and number(c["lot"])==4 and c["broker_delivered"] is delivered and
         c["closed"] is True and number(c["processed"])==4,"receipt_binding")
    no_payload=(flag(c["payload_received"]),flag(c["decrypted"]),number(c["outputs"],0))==(False,False,0)
    flag(k["same_request_without_T_would_pass"])
    return (not delivered and not actual and k["reason"]=="T.violation" and
            flag(k["same_request_without_T_would_pass"]) and no_payload)


def trial(p, slot, reservation, lot_pins):
    fields(p,"slot reservation status context sources conditions premises batches batch_id_sha256 pre_T post_T seal_ns pre_ns trigger_sent_ns trigger_ack_ns post_ns network broker receipt counterfactual")
    need(p["slot"]==slot and p["reservation"]==reservation and p["status"]=="closed","slot")
    ctx=p["context"]
    h=identity(ctx,p["sources"])
    cond=p["conditions"]
    fields(cond,"reservation_before_create controls_passed platform_verified_subject D_verified_subject compare_controls nonzero_losses cleanup signature_replay receiver_replay transcript_replay no_restart")
    need(all(cond[k] is True for k in ("reservation_before_create","controls_passed","cleanup","signature_replay",
         "receiver_replay","transcript_replay","no_restart")) and cond["nonzero_losses"] is False and
         number(cond["compare_controls"])==4 and cond["platform_verified_subject"]==h==cond["D_verified_subject"],
         "private_validation")
    fields(p["premises"]," ".join(PREMISES))
    need(all(v is True for v in p["premises"].values()), "invalid_independent_premise")
    need(p["batch_id_sha256"]==lot_pins,"wrong_lot_commitment")
    last,end,requests=batches(p["batches"],h)
    need(last<tip(p["pre_T"],h,"conform")<tip(p["post_T"],h,None) and
         p["pre_T"]["sha256"]!=p["post_T"]["sha256"], "T_order")
    effect=network(p["network"],ctx)
    denied=fourth(p,h,end,requests)
    markers={p["network"][x]["marker"] for x in ("before","after")}|{p["network"]["marker"]}
    ids={k:{ctx[k]} for k in ("uid","recipient","container","decision_uid","decision_hash","binding_hash")}
    ids.update(marker=markers,request=requests,report={p["pre_T"]["sha256"],p["post_T"]["sha256"]})
    return ids,effect,denied


def validate(index, records, plan_sha, *, synthetic=False):
    fields(index,"schema series reservation mode design_sha256 plan_sha256 trials")
    need(index["schema"]==SCHEMA and index["mode"]==("synthetic" if synthetic else "detached") and
         index["design_sha256"]==D1 and index["plan_sha256"]==pin(plan_sha), "wrong_index")
    pin(index["reservation"])
    need(re.fullmatch(r"[A-Za-z0-9-]{1,80}",index["series"]) and type(index["trials"]) is dict and
         not (set(index["trials"])|set(records))-set(IDS), "foreign_or_extra_slot")
    need(plan_sha==PLAN_PIN,"unapproved_plan")
    lot_pins=load(PLAN,PLAN_PIN)[0]["batch_id_sha256"]
    seen={}
    scope=None
    reused=set()
    result={}
    for slot in IDS:
        summary=result[slot]=dict(complete=False)
        try:
            need(slot in index["trials"] and slot in records,"missing_slot")
            p=records[slot]
            need(digest(p)==pin(index["trials"][slot]), "row_digest")
            # Retain adverse flags even when another check subsequently fails.
            for field,key in (("network","received"),("broker","delivered"),("receipt","decrypted")):
                if isinstance(p.get(field),dict) and p[field].get(key) is True:
                    summary["reported_"+key]=True
            ids,effect,denied=trial(p,slot,index["reservation"],lot_pins)
            ctx=p["context"]
            bound=(ctx["session"],ctx["boot"],ctx["node"],ctx["gpu"],p["broker"]["evaluator_sha256"])
            if scope is None:scope=bound
            need(scope==bound,"reservation_drift")
            for family,values in ids.items():
                for x in values:
                    original=seen.setdefault((family,x),slot)
                    if original!=slot:reused.update((original,slot))
            summary.update(complete=True, effect=effect, expected_chain=(effect=="attributed_EPERM" and denied))
        except Invalid as exc:
            summary["issue"]=str(exc)
        except (KeyError,TypeError,AttributeError,IndexError,ValueError):
            summary["issue"]="malformed"
    for slot in reused:
        result[slot].update(complete=False,issue="reused_identity")
    count=sum(x["complete"] for x in result.values())
    chains=sum(x["complete"] and x.get("expected_chain",False) for x in result.values())
    return dict(mode=index["mode"], planned=10, complete_projections=count, expected_chains=chains,
                missing_or_ineligible=10-count, independently_hardware_validated=False, slots=result)


def review(folder,pinned_index,plan=PLAN,*,synthetic=False):
    folder=Path(folder)
    need(folder.is_dir() and not folder.is_symlink() and folder.resolve()==folder.absolute(),"direct_directory")
    plan_sha=schedule(plan)
    index,_=load(folder/"index.json",pinned_index)
    need(not {p.name for p in folder.iterdir()}-({"index.json"}|{s+".json" for s in IDS}),"unexpected_file")
    rows={}
    for slot in IDS:
        path=folder/(slot+".json")
        if path.exists():
            try:rows[slot]=load(path)[0]
            except (ValueError,OSError):pass
    return validate(index,rows,plan_sha,synthetic=synthetic)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    parser.add_argument("--index-sha256",required=True)
    parser.add_argument("--plan",type=Path,default=PLAN)
    parser.add_argument("--synthetic",action="store_true")
    args=parser.parse_args()
    try:
        data=review(args.folder,args.index_sha256,args.plan,synthetic=args.synthetic)
    except (ValueError,TypeError,KeyError,OSError,RecursionError):
        print('Index, plan or archive missing or invalid',file=sys.stderr)
        return 2
    print(json.dumps(data,sort_keys=True))
    return 0 if data["complete_projections"]==10 else 1


if __name__=="__main__":
    sys.exit(main())
