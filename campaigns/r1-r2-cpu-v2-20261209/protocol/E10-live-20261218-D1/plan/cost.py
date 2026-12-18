"""Replay D1 encrypted cost arms offline and export only bounded numeric fields."""
import argparse
import collections
import json
from pathlib import Path
import random
import statistics
import sys
import tempfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import collect as c
from collect import need, dump, read, sha, exact
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"app"))
import e10_workload as w

SCHEMA="RuntimeGuard/E10/cost-public/v1"
PIN="7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c"
PRODUCTS=("Credit card","Credit reporting or other personal consumer reports","Student loan")
FCOST=("manifest.json","arms.jsonl","statistics.json")
def plan(phase):
    raw=read(Path(__file__).resolve().parent,"frozen.json")
    need(sha(raw)==PIN and phase in ("pilot","main","valid"),"unfrozen input")
    obj=c.v.parse(raw)
    if phase=="valid":
        rows=[dict(slot=s["slot"]+f"-L-{i:02}",phase="valid",lot=i,rep=s["rep"],position=0,arm="guard")
              for s in obj["slots"] if s.get("case")=="valid" for i in range(1,11)]
        return rows,obj["documents"]
    return [s for s in obj["slots"] if s["phase"]==phase],obj["documents"]

def evidence(folder,name):
    return c.v.parse(read(folder,name))

def integer(x,n=1,m=2**63-1):
    need(type(x) is int and n<=x<=m,"numeric field outside bounds")
    return x

def row(s):
    return dict(arm=s["arm"],lot=s["lot"])

def cycle(wdir,slots,docs,group,seen):
    root,broker=wdir/"transaction",wdir/"e10-broker"
    expected=evidence(root,"expected")
    spec=evidence(root,"spec")
    enrolled=evidence(root,"enrolled")
    pin=evidence(broker,"schedule.json")
    sid=expected["session"]
    pl=expected["e10"]
    schedule=pl["schedule"]
    size=len(schedule)
    need(0<size<=20 and size%2==0 and size<=len(slots) and schedule==[row(s) for s in slots[:size]]
         and spec["engine"]=="vllm" and spec["rows"]==schedule
         and pin==dict(plan=pl,rows=schedule),"foreign or reordered cycle")
    functional=slots[0]["phase"]=="valid"
    need((size==10 and [r["lot"] for r in schedule]==list(range(1,11))) if functional
         else len({r["lot"] for r in schedule[::2]})*2==size,"batch reused in cycle")
    need(enrolled==dict(recipient=pl["recipient"],uid=expected["uid"],session=sid),"enrollment drift")
    for value in (enrolled["uid"],pl["recipient"]):
        need(value not in seen,"reused identity")
        seen.add(value)
    pub=w.verify_key(pl)
    verifier=Ed25519PublicKey.from_public_bytes(read(root,"verifier-pub"))
    ctx=w.sha(expected)
    def frame(i):
        tx=None
        if i:
            raw=read(root,"tx-"+w.file_name(ctx,i))
            packet=w.readwire(raw)
            exact(packet,"signature body")
            tx=packet["body"]
            verifier.verify(w.un64(packet["signature"]),w.COMMAND+w.wire(tx))
            need(tx["index"]==i and tx["context"]==ctx and tx["issued"]<pl["deadline"],"command drift")
        rx=read(root,f"rx-{i:04d}")
        answer=w.decode_response(rx,pub,ctx,i,w.sha(tx) if tx else None)
        return (tx["data"] if tx else None),answer
    for pattern,n in (("rx-*",size*2+2),("tx-e10-*",size*2+1),("batch-*",size),("begin-*",size)):
        need(len(list(root.glob(pattern)))==n,"missing or extra response")
    for suffix in ("reserved","request","possession","reply"):
        need(len(list(broker.glob("*."+suffix)))==size,"missing or extra broker record")
    _,ready=frame(0)
    sentinel=evidence(wdir,"result")
    need(sentinel["engine"]=="vllm" and sentinel["cuda_sentinel"] is True and sentinel["finite"] is True
         and ready==evidence(root,"ready")==dict(event="ready",slots=size,sentinel=w.sha(sentinel)),
         "missing warm sentinel")
    tip=w.sha([])
    output=[]
    seq=0
    last_guest=last_broker=0
    for j,item in enumerate(schedule):
        s=slots[j]
        b=evidence(root,f"begin-{j+1:02}")
        reserved=evidence(broker,f"{j:03}.reserved")
        need(b["row"]==item and all(item[k]==reserved[k] for k in ("arm","lot")),"wrong reservation")
        q=evidence(broker,f"{j:03}.request")
        w.challenge(q,expected,item)
        need(q["sequence"]==(j+1 if functional else 1+j//2) and q["nonce"] not in seen,"wrong sequence or nonce reuse")
        seen.add(q["nonce"])
        cmd,proof=frame(2*j+1)
        need(cmd==dict(op="prove",request=q) and proof==dict(event="proof",id=w.sha(q),
             pop=evidence(broker,f"{j:03}.possession")["signature"]),"wrong recipient challenge")
        pub.verify(w.un64(proof["pop"]),w.wire(q),w.pss(),hashes.SHA256())
        cmd,result=frame(2*j+2)
        rec=evidence(root,f"batch-{j+1:02}")
        envelope=evidence(broker,f"{j:03}.reply")
        reply=envelope["reply"]
        box=cmd["box"]
        lot=item["lot"]
        need(cmd==dict(op="deliver",request=q,reply=reply,box=box) and box["aad"]==dict(batch=lot,ids=docs[lot-1])
             and w.sha(box)==q["box_digest"] and reply["id"]==w.sha(q) and reply["delivered"] is True
             and len(w.un64(reply["wrapped"]))==384,"wrong delivery or missing ciphertext")
        v=reply["verdict"]
        guard=item["arm"]=="guard"
        need(v["signature_verified"] is guard and v["valid"] is True and v["authorized_and_compliant"] is True
             and v["reason"]=="grant","unverified grant")
        if guard:
            need(integer(v["report_sequence"])>seq,"reused guard report")
            seq=v["report_sequence"]
        need(rec["data"]==result and result["id"]==w.sha(q) and result["event"]=="batch"
             and all(q[k]==result[k] for k in ("arm","lot","sequence")) and result["reason"]=="grant"
             and all(result[k] is True for k in ("delivered","decrypted","valid","authorized_and_compliant")),
             "receipt mismatch")
        outputs=result["outputs"]
        need([x["id"] for x in outputs]==docs[lot-1],"wrong documents or order")
        docs_out=[]
        for i,x in enumerate(outputs,1):
            token=integer(x["token_id"],32,34)
            need(x["product"]==PRODUCTS[token-32],"inconsistent returned class")
            docs_out.append(dict(index=i,input_tokens=integer(x["input_tokens"],1,4095),
                                 generated_tokens=integer(x["generated_tokens"],1,1),
                                 token_id=token,elapsed_ns=integer(x["elapsed_ns"])))
        start,unwrap,decrypted,end=(integer(result[k]) for k in ("begin_ns","unwrap_start_ns","decrypt_end_ns","end_ns"))
        request,issued=integer(envelope["start_ns"]),integer(envelope["end_ns"])
        need(last_guest<=start<=unwrap<decrypted<end and last_broker<=request<issued,"local clock inversion")
        last_guest,last_broker=end,issued
        tip=w.sha([tip,result])
        output.append(dict(slot=s["slot"],cycle=group,position=s["position"],arm=s["arm"],rep=s["rep"],lot=lot,
                           signature_verified=guard,valid=True,authorized_and_compliant=True,delivered=True,decrypted=True,
                           consume_ns=end-start,unwrap_decrypt_ns=decrypted-unwrap,release_ns=issued-request,
                           completion_ns=integer(rec["spent_ns"]),documents=docs_out))
    cmd,closed=frame(2*size+1)
    need(cmd=={"op":"close"} and closed==evidence(root,"close")==dict(event="closed",processed=size,chain=tip,
         refused=False),"bad terminal receipt")
    return output,sha(dump(dict(cycle=group,context=ctx,chain=tip,ready=ready)))

def bootstrap(deltas,refs):
    need(set(deltas)==set(range(1,11)) and len({len(v) for v in deltas.values()})==1,"whole batches only")
    m=[statistics.mean(deltas[i]) for i in range(1,11)]
    rng=random.Random(60001)
    x=sorted(sum(rng.choices(m,k=10))/10 for _ in range(10000))
    lo,hi=x[249],x[9749]
    ref=statistics.mean(refs)
    return dict(mean_ns=statistics.mean(m),ci95_ns=[lo,hi],reference_ns=ref,relative_half_width=(hi-lo)/(2*ref),
                clusters=10,draws=10000,seed=60001)

def analyze(m,body):
    exact(m,"schema phase design_sha256 private_commitments timing")
    need(m["schema"]==SCHEMA and m["design_sha256"]==PIN and dump(m["timing"])==dump(timing()),"phase drift")
    slots,_=plan(m["phase"])
    data=[c.v.parse(line) for line in body.splitlines()]
    need(0<len(data)<=len(slots) and len(data)%2==0 and b"".join(dump(d) for d in data)==body,"unpaired arms")
    commits=m["private_commitments"]
    need(type(commits) is list and len(set(commits))==len(commits),"duplicated cycle")
    for h in commits:
        c.hexfield(h)
    last=0
    lots=set()
    for r,s in zip(data,slots):
        exact(r,"slot cycle position arm rep lot signature_verified valid authorized_and_compliant delivered decrypted "
                "consume_ns unwrap_decrypt_ns release_ns completion_ns documents")
        need(all(type(r[k]) is type(s[k]) and r[k]==s[k] for k in ("slot","position","arm","rep","lot"))
             and r["signature_verified"] is (s["arm"]=="guard")
             and all(r[k] is True for k in ("valid","authorized_and_compliant","delivered","decrypted")),
             "wrong arm, order or verdict")
        g=integer(r["cycle"])
        need(g==s["rep"] if m["phase"]=="valid" else
             (g==last or (g==last+1 and s["position"]==0)),"cycle cuts a pair or valid session")
        if g!=last:
            lots.clear()
        if s["position"]==0:
            need(s["lot"] not in lots,"cycle repeats a lot")
            lots.add(s["lot"])
        last=g
        need(integer(r["release_ns"])<=integer(r["completion_ns"]) and len(r["documents"])==10,"time or count")
        for i,x in enumerate(r["documents"],1):
            exact(x,"index input_tokens generated_tokens token_id elapsed_ns")
            integer(x["index"],i,i)
            integer(x["input_tokens"],1,4095)
            integer(x["generated_tokens"],1,1)
            integer(x["token_id"],32,34)
            integer(x["elapsed_ns"])
        need(integer(r["unwrap_decrypt_ns"])+sum(x["elapsed_ns"] for x in r["documents"])
             <=integer(r["consume_ns"]),"impossible guest timing")
    need(last==len(commits),"missing cycle commitment")
    if m["phase"]=="valid":
        need(len(data)==10*last,"incomplete ten-lot session")
        times=[x["elapsed_ns"] for r in data for x in r["documents"]]
        return dict(phase="valid",scope="positive sessions only",complete_inventory=len(data)==len(slots),
                    valid_sessions=last,target_valid_sessions=10,classification_mean_ns=statistics.mean(times),
                    classifications=len(times),key_deliveries=len(data),hardware_qualification=False,
                    private_only="signed commands, recipient receipts, document identity and live policy evidence")
    metrics=("classification_ns","release_ns","completion_ns","unwrap_decrypt_ns","consume_ns")
    effects={k:collections.defaultdict(list) for k in metrics}
    refs={k:[] for k in metrics}
    mismatch=0
    def add(k,x,y):
        effects[k][lot].append(x-y)
        refs[k].append(y)
    for a,b in zip(data[::2],data[1::2]):
        g,t=(a,b) if a["arm"]=="guard" else (b,a)
        lot=g["lot"]
        for x,y in zip(g["documents"],t["documents"]):
            need(x["input_tokens"]==y["input_tokens"],"paired input length drift")
            mismatch+=int(x["token_id"]!=y["token_id"])
            add("classification_ns",x["elapsed_ns"],y["elapsed_ns"])
        for k in metrics[1:]:
            add(k,g[k],t[k])
    complete=len(data)==len(slots)
    stats={}
    for k in metrics:
        stats[k]=dict(pairs=len(refs[k]),reference_ns=statistics.mean(refs[k]),
                      mean_ns=statistics.mean(d for lotvalues in effects[k].values() for d in lotvalues))
        if complete and m["phase"]=="main":
            stats[k].update(bootstrap(effects[k],refs[k]))
    return dict(phase=m["phase"],scope="paired receipt accounting only",complete_inventory=complete,
                document_pairs=len(data)*5,target_pairs=len(slots)*5,classifications=len(data)*10,
                key_deliveries=len(data),discordant_outputs=mismatch,contrast="guard minus control",
                effects=stats,hardware_qualification=False,
                private_only="signed commands, recipient receipts, document identity and live policy evidence")

def timing():
    return dict(controller="CLOCK_MONOTONIC",guest="CLOCK_MONOTONIC",unit="ns",
                interhost_subtraction=False,clock_resolution_ns=None,absolute_error_bound_ns=None,
                completion="controller release start through observation of the completed delivery task",
                release="controller broker call including recipient proof",
                classification="guest sequential classification per document")

def replay(folder):
    need(not folder.is_symlink() and {p.name for p in folder.iterdir()}==set(FCOST)|{"SHA256SUMS"},"unexpected files")
    files={f:read(folder,f) for f in FCOST}
    need(c.checksum_table(files)==read(folder,"SHA256SUMS"),"checksum mismatch")
    m=c.v.parse(files["manifest.json"])
    need(dump(m)==files["manifest.json"],"noncanonical manifest")
    stats=analyze(m,files["arms.jsonl"])
    need(dump(stats)==files["statistics.json"],"summary drift")
    return stats

def export(phase,out,paths):
    slots,docs=plan(phase)
    rows=[]
    commits=[]
    seen=set()
    for i,folder in enumerate(paths,1):
        need(not folder.is_symlink(),"direct evidence directory required")
        records,h=cycle(folder,slots[len(rows):],docs,i,seen)
        rows.extend(records)
        commits.append(h)
    m=dict(schema=SCHEMA,phase=phase,design_sha256=PIN,private_commitments=commits,timing=timing())
    body=b"".join(dump(r) for r in rows)
    stats=analyze(m,body)
    files=dict(zip(FCOST,(dump(m),body,dump(stats))))
    need(not out.exists() and not out.is_symlink(),"new export path required")
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        staging=Path(temp)/"public"
        staging.mkdir()
        for name,content in files.items():
            (staging/name).write_bytes(content)
        (staging/"SHA256SUMS").write_bytes(c.checksum_table(files))
        result=replay(staging)
        staging.rename(out)
    return result

def archived(source,phase):
    """Resolve only a consecutive prefix of retired, verified D1 cycles."""
    frozen=evidence(Path(__file__).resolve().parent,"frozen.json")
    need(frozen==evidence(source,"design.json"),"private design differs from frozen design")
    ids={"valid":[f"D1-F-valid-{i:02}" for i in range(1,11)],
         "pilot":["cost-00"],"main":[f"cost-{i:02}" for i in range(1,8)]}[phase]
    paths=[]
    boot=session=None
    gap=False
    for name in ids:
        if not (source/(name+".verified")).exists():
            gap=True
            continue
        need(not gap and evidence(source,name+".rc")==0,"missing predecessor or failed run")
        res=evidence(source,name)
        if boot is None:
            boot,session=res["boot"],res["reservation"]
        need(boot and session and boot==res["boot"] and session==res["reservation"] and
             res["uid_slot"]==name,"wrong reservation")
        verified=evidence(source,name+".verified")
        label=verified["folder"]
        need(c.re.fullmatch(r"vllm-[a-zA-Z0-9._-]+",label),"unsafe folder")
        p=source/label
        need(not p.is_symlink() and not (p/"error").exists(),"held Pod")
        spec=evidence(p/"transaction","spec")
        need(evidence(p,"pod-record")["uid"]==verified["uid"]==evidence(p/"transaction","expected")["uid"]
             and spec["uid_slot"]==name and res["rows"]==spec["rows"] and
             verified["tip"]==evidence(p/"transaction","close")["chain"]
             and verified["lots"]==len(spec["rows"]) and verified["requests"]==10*verified["lots"],
             "inconsistent cycle inventory")
        need(evidence(p,"corroborated")["cuda_nvml_assignment"] is True and
             evidence(p,"comparison.json")["numerical_controls"]==4,"incomplete sentinel")
        for suffix in ("00","01"):
            read(p,f"removed-{suffix}.json")
        paths.append(p)
    need(paths,"no verified prefix to export")
    return paths

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest="command",required=True)
    sub=modes.add_parser("export")
    sub.add_argument("phase",choices=["pilot","main","valid"])
    sub.add_argument("public",type=Path)
    sub.add_argument("cycles",type=Path,nargs="+")
    sub=modes.add_parser("from-run")
    sub.add_argument("phase",choices=["pilot","main","valid"])
    sub.add_argument("source",type=Path)
    sub.add_argument("public",type=Path)
    modes.add_parser("replay").add_argument("public",type=Path)
    a=cli.parse_args()
    if a.command=="from-run":
        result=export(a.phase,a.public,archived(a.source,a.phase))
    elif a.command=="export":
        result=export(a.phase,a.public,a.cycles)
    else:
        result=replay(a.public)
    print(json.dumps(result,sort_keys=True))
