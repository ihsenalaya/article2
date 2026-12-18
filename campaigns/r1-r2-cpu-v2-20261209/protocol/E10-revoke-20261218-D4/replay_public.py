"""Public checksums, logic and timing replay. No unredacted input required."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics

def need(ok):
    if not ok:
        raise ValueError("invalid or inconsistent NV1 evidence")

def serial(x):
    return json.dumps(x,sort_keys=True,allow_nan=False,separators=(",",":")).encode()+b"\n"

def parse(b):
    x=json.loads(b)
    need(serial(x)==b)
    return x

def token(s):
    return type(s) is str and len(s)==64 and all(t in "0123456789abcdef" for t in s)

def replay(folder):
    expected={"manifest.json","statistics.json","trials.jsonl"}
    need(not folder.is_symlink() and folder.is_dir() and {p.name for p in folder.iterdir()}==expected|{"SHA256SUMS"})
    for p in folder.iterdir():
        need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=100000)
    data={name:(folder/name).read_bytes() for name in expected}
    need((folder/"SHA256SUMS").read_bytes()=="".join(hashlib.sha256(data[f]).hexdigest()+"  "+f+"\n"
                                                    for f in sorted(data)).encode())
    m=parse(data["manifest.json"])
    stats=parse(data["statistics.json"])
    trials=[parse(line) for line in data["trials.jsonl"].splitlines(keepends=True)]
    n=len(trials)
    need(1<=n<=10 and m["schema"]==stats["schema"]=="RuntimeGuard/E10/D4/NV1/public/v1")
    need(m["design_sha256"]=="7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c" and
         m["slots"]==[f"D4-F-revoke-{i:02}" for i in range(1,n+1)] and token(m["freeze_sha256"]) and token(m["stack_sha256"]))
    need(m["series"]==stats["series"]=="E10-revoke-20261218-D4" and
         m["reference_series"]=="E10-live-20261218-D1" and token(m["generated_tree_sha256"]) and
         type(m["generated_files"]) is int and m["generated_files"]>=13 and
         m["continuation_sha256"]=="6d8e142321e4705ac881b0b1a7fd7213680c7b62455629e81c72d94f4ce668d8")
    need(len(m["mapping"])==n)
    for i,entry in enumerate(m["mapping"],1):
        ref=dict(block=f"F-{i:02}",case="revoke",family="revocation",phase="functional",rep=i,
                 slot=f"D1-F-revoke-{i:02}")
        need(entry==dict(slot=m["slots"][i-1],reference_slot=ref["slot"],
                         reference_sha256=hashlib.sha256(serial(ref)[:-1]).hexdigest()))
    seen=set()
    spans=["delete_roundtrip_ns","request_to_confirmed_ns","last_grant_before_request_ns",
           "confirmation_to_fourth_request_ns","fourth_broker_ns","confirmation_to_refusal_ns"]
    for row,slot in zip(trials,m["slots"]):
        h=row["evidence_sha256"]
        need(token(h) and h not in seen and row["slot"]==slot)
        seen.add(h)
        need(row["delete_status"] in (200,202) and 1<=row["authoritative_reads"]<=5 and
             row["positive_grants"]==3 and row["classified_documents"]==30 and
             row["withdrawal_confirmed"] is True and row["request_four_observed"] is True and
             row["payload_received"] is False and row["fourth_decrypted"] is False and
             row["verified_cleanup_reads"]==2 and 2<=row["result_boundary"]<=row["reports"] and
             0<=row["revoked_reports"]<=row["reports"]-row["result_boundary"] and
             4<=row["prewithdrawal_t_sequence"]<=row["reports"])
        need(row["broker_outcome"] in ("D.revoked","unexpected_grant","different_reason","invalid_native_report") and
             all(type(row[k]) is bool for k in ("broker_delivered","signature_verified","valid","authorized_and_compliant")))
        need((row["broker_outcome"]=="unexpected_grant") is row["broker_delivered"])
        need(all(type(row[f]) is int and row[f]>=0 for f in spans[:-1]) and
             row["delete_roundtrip_ns"]<=row["request_to_confirmed_ns"] and row["fourth_broker_ns"]>0)
        denied=row["broker_outcome"]=="D.revoked"
        need(row["confirmed_revocation_refusal"] is denied)
        if denied:
            need(row["valid"] and row["signature_verified"] and row["confirmation_to_refusal_ns"]==
                 row["confirmation_to_fourth_request_ns"]+row["fourth_broker_ns"])
        else:
            need(row["confirmation_to_refusal_ns"] is None)
    computed={}
    for f in spans:
        values=[x[f] for x in trials if x[f] is not None]
        if values:
            computed[f]=dict(count=len(values),minimum=min(values),median=statistics.median(values),maximum=max(values))
    need(serial(computed)==serial(stats["spans"]) and stats["planned"]==10 and stats["closed"]==n and
         stats["missing"]==10-n and stats["inventory_complete"] is (n==10) and stats["positive_grants"]==3*n and
         stats["classifications"]==30*n and stats["fourth_decryptions"]==0 and
         stats["unexpected_grants"]==sum(x["broker_delivered"] for x in trials) and
         stats["confirmed_fourth_refusals"]==sum(x["confirmed_revocation_refusal"] for x in trials) and
         stats["unit"]=="ns" and stats["clock"]=="controller CLOCK_MONOTONIC" and
         stats["hardware_qualification"] is False and stats["exposure_end_observed"] is False and
         stats["absolute_uncertainty_ns"] is None)
    return {k:stats[k] for k in ("closed","missing","classifications","confirmed_fourth_refusals","unexpected_grants",
                                 "fourth_decryptions","spans")}

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory",type=Path)
    print(json.dumps(replay(cli.parse_args().directory),sort_keys=True))
