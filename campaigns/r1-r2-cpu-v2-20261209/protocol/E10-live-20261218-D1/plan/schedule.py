"""E10 D1 design and controller journal. No grant, launch or publication operations."""
import ast
import collections
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

BASE = Path(__file__).resolve().parents[2]
SERIES = "E10-live-20261218-D1"
CASES = {
    "session": "valid",
    "binding": "uncertified unapproved_boot stale_gpu cross_session wrong_d wrong_p wrong_generation wrong_uid "
               "wrong_node wrong_cgroup unassigned_gpu wrong_recipient wrong_challenge bad_signature stale_sequence wrong_lot",
    "device": "gpu_allow gpu_deny",
    "network": "violation",
    "revocation": "revoke",
    "recreation": "recreate",
    "quality": "incomplete expired",
}
PINS = {
    "E10-local-20261218-C1/matrix.py": "90b68a1040dcaa378aa088869d44dbf126b689012cd06a11a1cdf619957c1ae1",
    "../experiments/HCPU/HCPU-R1-20261217/kind/batches.json": "625b1a6e996be6f581488c7a0f8923ce7d2f90b6b4c8b1d8caa6b9bcbef096a7",
    "H100-R3-20261217/inputs.json": "aac1be163899c63430dfec7ce091e5c7f143f08a0cc252625c185e75bd621092",
    "../experiments/HCPU/H100-launch-20261218-A11/events.json": "75f0cb178d5be7e93923e6c5031cafc531114afd5b16045a782e689076e98da6",
}
GATES = ("allocation_stop", "image_model", "live_attestation", "enforcement", "external_services",
         "clocks", "recipient", "recovery", "publication")
STAGES = {"pilot":"paired_engine_and_cache", "main":"pilot_review", "signature":"dedicated_vtpm"}
TARGET_S, LIMIT_S, EXIT_S, MAX_S = 3000, 3600, 900, 10800

def require(cond, reason):
    if not cond:
        raise ValueError(reason)

def canonical(x):
    return json.dumps(x, sort_keys=True, allow_nan=False, separators=(",",":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def artifact(path):
    p = Path(path)
    require(p.is_file() and p.stat().st_size>0, "missing or empty evidence")
    with p.open("rb") as f:
        h=hashlib.sha256()
        for data in iter(lambda:f.read(1024*1024),b""):
            h.update(data)
        return h.hexdigest()

def inputs():
    for name,pin in PINS.items():
        require(artifact(BASE/name)==pin, "source pin changed: "+name)
    matrix,batches,inputs,a11 = (BASE/name for name in PINS)
    # The C1 order is a literal tuple. Never execute the older client or import its authority.
    order, = [ast.literal_eval(x.value) for x in ast.walk(ast.parse(matrix.read_text())) if isinstance(x,ast.YieldFrom)]
    batches = json.loads(batches.read_bytes())
    require([d["batch"] for d in batches]==list(range(1,11)) and all(len(d["ids"])==10 for d in batches)
            and len({i for d in batches for i in d["ids"]})==100,"document identity")
    return order, [d["ids"] for d in batches], json.loads(inputs.read_bytes()), json.loads(a11.read_bytes())

def build_plan():
    order,docs,inp,_ = inputs()
    slots = []
    for rep in range(1,11):
        for family,cases in CASES.items():
            for case in cases.split():
                slots.append(dict(slot=f"D1-F-{case}-{rep:02}",phase="functional",rep=rep,
                                  family=family,case=case,block=f"F-{rep:02}"))
    for j,(phase,rep,lot,position,arm) in enumerate(order):
        slots.append(dict(slot=f"D1-{phase}-{rep}-{lot:02}-{arm}",phase=phase,rep=rep,lot=lot,
                          position=position,arm=arm,requests=10,block=f"cost-{1+j//2:02}"))
    for i in range(1,1001):
        slots.append(dict(slot=f"D1-V-{i:04}",phase="signature",index=i,block=f"V-{1+(i-1)//100:02}"))
    return dict(schema="rg-e10-design/v1",series=SERIES,authorization=False,source_pins=dict(PINS),
                platform=dict(gpu_count=1,cc="ON",cluster="K3s",mode="enforce",engine="vLLM 0.34.0",
                              image="vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484",
                              model=inp["model"]["name"],revision=inp["model"]["revision"],dtype="bfloat16",
                              tp=1,max_model_len=4096,max_num_seqs=1,temperature=0),
                documents=docs,slots=slots,seed=60001,automatic_extension=False,deadline_s=MAX_S,exit_s=EXIT_S,
                analysis=dict(cases=24,repetitions=10,pilot_pairs=20,main_pairs=300,signatures=1000,
                              contrast="guard minus control",resample="ten whole batches",draws=10000,
                              ci=0.95,relative_half_width_target=0.01))

def validate_plan(plan):
    require(canonical(plan)==canonical(build_plan()), "design drift or wrong series")
    slots=plan["slots"]
    require(len({x["slot"] for x in slots})==len(slots)==1304,"slot uniqueness")
    pairs=slots[240:304]
    for x,y in zip(pairs[::2],pairs[1::2]):
        require({x["arm"],y["arm"]}=={"control","guard"} and x["position"]==0 and y["position"]==1
                and all(x[k]==y[k] for k in ("block","phase","lot","rep")),"wrong pair")
    first = pairs[::2]
    required = {("main",i,b) for i in range(1,4) for b in range(1,11)} | {("pilot",0,1),("pilot",0,2)}
    require({(s["phase"],s["rep"],s["lot"]) for s in first}==required,"lot coverage")
    require([sum(s["rep"]==i and s["arm"]=="guard" for s in first) for i in range(4)]==[1,5,5,5],"arm imbalance")
    for lot in range(1,11):
        require(len({s["arm"] for s in first[2:] if s["lot"]==lot})==2,"per-lot order")
    return sha(canonical(plan))

def linux_clock():
    return (time.time(),time.clock_gettime(time.CLOCK_BOOTTIME),
            Path("/proc/sys/kernel/random/boot_id").read_text().strip())

def positive(value):
    return type(value) in (float,int) and math.isfinite(value) and value>0

class Ledger:
    """Private, crash-conservative journal on one non-networked Linux filesystem.
    A slot becomes irrevocable before resource creation. Never run via a clone.
    """
    @classmethod
    def create(cls,path,plan,*,reservation,start_utc,start_boot,boot_id,max_usd,rate_usd_h,
               clock=linux_clock,duration_s=MAX_S):
        pin=validate_plan(plan)
        require(boot_id and reservation and all(map(positive,(start_utc,start_boot,max_usd,rate_usd_h,duration_s)))
                and duration_s<=MAX_S,"invalid or missing reservation terms")
        hard=min(duration_s,3600*max_usd/rate_usd_h)
        require(hard>EXIT_S,"no measurement time")
        os.close(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600))
        with contextlib.closing(sqlite3.connect(path)) as db,db:
            db.executescript("""
              CREATE TABLE lease(res TEXT PRIMARY KEY,pin TEXT,utc REAL,boot REAL,boot_id TEXT,hard REAL,
                                 max_usd REAL,rate REAL,high REAL,halted INTEGER);
              CREATE TABLE gate(name TEXT PRIMARY KEY,proof TEXT,t REAL);
              CREATE TABLE run(idx INTEGER PRIMARY KEY,slot TEXT UNIQUE,nonce TEXT UNIQUE,start REAL,
                               deadline REAL,end REAL,status TEXT,proof TEXT);
              CREATE TABLE export(idx INTEGER,snapshot TEXT UNIQUE,commit_sha TEXT UNIQUE,receipt TEXT UNIQUE,t REAL);
              CREATE TABLE incident(t REAL,proof TEXT);
            """)
            db.execute("INSERT INTO lease VALUES(?,?,?,?,?,?,?,?,0,0)",
                       (reservation,pin,start_utc,start_boot,boot_id,hard,max_usd,rate_usd_h))
        return cls.open(path,plan,reservation,clock=clock)

    @classmethod
    def open(cls,path,plan,reservation,*,clock=linux_clock):
        pin=validate_plan(plan)
        obj=cls()
        obj.db=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=rw",uri=True,timeout=2)
        obj.db.row_factory=sqlite3.Row
        obj.db.execute("PRAGMA synchronous=FULL")
        try:
            # Keep ownership across transactions. OS releases the lock on death.
            obj.owner=os.open(str(Path(path).resolve())+".owner",os.O_RDWR|os.O_CREAT,0o600)
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(obj.owner,msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(obj.owner,fcntl.LOCK_EX|fcntl.LOCK_NB)
            row=obj.db.execute("SELECT * FROM lease").fetchone()
            require(row["res"]==reservation and row["pin"]==pin,"reservation or plan mismatch")
            obj.clock=clock
            obj.slots=json.loads(canonical(plan["slots"]))
            obj.pin=pin
            obj.reservation=reservation
            return obj
        except BaseException:
            obj.close()
            raise

    def close(self):
        self.db.close()
        if getattr(self,"owner",None) is not None:
            os.close(self.owner)
            self.owner=None

    @contextlib.contextmanager
    def _tx(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row=self.db.execute("SELECT * FROM lease").fetchone()
            utc,boot,boot_id=self.clock()
            require(boot_id==row["boot_id"] and positive(utc) and positive(boot) and boot>=row["boot"],"clock continuity")
            elapsed=max(utc-row["utc"],boot-row["boot"],row["high"])
            self.db.execute("UPDATE lease SET high=?",(elapsed,))
            yield elapsed,row

    def _latest(self):
        return self.db.execute("SELECT * FROM run ORDER BY idx DESC LIMIT 1").fetchone()

    def _export(self):
        r=self.db.execute("SELECT idx,t FROM export ORDER BY rowid DESC LIMIT 1").fetchone()
        return (r["idx"],r["t"]) if r else (-1,0)

    def qualify(self,name,evidence):
        require(name in GATES+tuple(STAGES.values()),"unknown qualification")
        proof=artifact(evidence)
        with self._tx() as (elapsed,lease):
            require(not lease["halted"] and elapsed<lease["hard"]-EXIT_S,"closed")
            if name in STAGES.values():
                prev=self._latest()
                phase=next(k for k,v in STAGES.items() if v==name)
                require(prev and prev["status"] in ("complete","adverse")
                        and prev["idx"]+1==next(i for i,s in enumerate(self.slots) if s["phase"]==phase)
                        and self._export()[0]==prev["idx"],"prerequisite stage not checkpointed")
            self.db.execute("INSERT INTO gate VALUES(?,?,?)",(name,proof,elapsed))

    def reserve(self,slot,bound_s):
        """bound_s must cover the remaining indivisible unit and its export, including the partner."""
        require(positive(bound_s),"missing time bound")
        with self._tx() as (elapsed,lease):
            latest=self._latest()
            require(not lease["halted"] and (latest is None or latest["status"] in ("complete","adverse")),"hold or pending reservation")
            idx=latest["idx"]+1 if latest else 0
            require(idx<len(self.slots) and self.slots[idx]["slot"]==slot,"expired, missing or substituted slot")
            item=self.slots[idx]
            gates=set(GATES)
            if item["phase"] in STAGES:
                gates.add(STAGES[item["phase"]])
            require(gates<={r["name"] for r in self.db.execute("SELECT name FROM gate")},"missing qualification")
            last,at=self._export()
            if latest and self.slots[idx-1]["block"]!=item["block"]:
                require(last==idx-1,"unconfirmed block")
            require(elapsed+bound_s<=lease["hard"]-EXIT_S,"insufficient exit margin")
            require(elapsed-at<TARGET_S and elapsed+bound_s<=at+LIMIT_S,"export due")
            challenge=secrets.token_hex(32)
            self.db.execute("INSERT INTO run VALUES(?,?,?,?,?,NULL,'pending',NULL)",
                            (idx,slot,challenge,elapsed,elapsed+bound_s))
            return challenge

    def finish(self,slot,challenge,status,evidence):
        require(status in ("complete","adverse","hold"),"bad result class")
        proof=artifact(evidence)
        with self._tx() as (elapsed,lease):
            r=self._latest()
            require(r and r["status"]=="pending" and r["slot"]==slot and r["nonce"]==challenge,"already used or wrong ticket")
            if elapsed>r["deadline"] or elapsed>=lease["hard"]-EXIT_S or elapsed>self._export()[1]+LIMIT_S:
                self.db.execute("UPDATE lease SET halted=1")
            if status=="hold":
                self.db.execute("UPDATE lease SET halted=1")
            self.db.execute("UPDATE run SET end=?,status=?,proof=? WHERE idx=?",(elapsed,status,proof,r["idx"]))

    def incident(self,evidence):
        proof=artifact(evidence)
        with self._tx() as (elapsed,_):
            self.db.execute("INSERT INTO incident VALUES(?,?)",(elapsed,proof))
            self.db.execute("UPDATE lease SET halted=1")

    def _snapshot(self):
        return sha(canonical(dict(reservation=self.reservation,plan=self.pin,
            gates=[list(r) for r in self.db.execute("SELECT name,proof,t FROM gate ORDER BY name")],
            run=[list(r) for r in self.db.execute("SELECT * FROM run ORDER BY idx")],
            incidents=[list(r) for r in self.db.execute("SELECT t,proof FROM incident ORDER BY rowid")])))

    def snapshot(self):
        with self._tx():
            return self._snapshot()

    def checkpoint(self,snapshot,commit_sha,receipt):
        """Record a separately validated receipt after the remote content has been recovered."""
        require(re.fullmatch("[0-9a-f]{40}",commit_sha),"missing remote commit")
        proof=artifact(receipt)
        with self._tx() as (elapsed,_):
            r=self._latest()
            incident=self.db.execute("SELECT 1 FROM incident").fetchone()
            qualification=self.db.execute("SELECT 1 FROM gate").fetchone()
            require((incident or (r and r["status"]!="pending") or (not r and qualification))
                     and self._snapshot()==snapshot,"no completed progress or stale receipt")
            last,at=self._export()
            require(not self.db.execute("SELECT 1 FROM export WHERE commit_sha=? OR receipt=? OR snapshot=?",
                                        (commit_sha,proof,snapshot)).fetchone(),"replayed checkpoint")
            if elapsed-at>LIMIT_S:
                self.db.execute("UPDATE lease SET halted=1")
            done=r["idx"]-(r["status"]=="pending") if r else -1
            self.db.execute("INSERT INTO export VALUES(?,?,?,?,?)",(done,snapshot,commit_sha,proof,elapsed))

    def status(self):
        with self._tx() as (elapsed,lease):
            last,at=self._export()
            r=self._latest()
            idx=r["idx"]+1 if r else 0
            counts=collections.Counter()
            for item in self.db.execute("SELECT idx,status FROM run"):
                counts[self.slots[item["idx"]]["phase"]+"."+item["status"]]+=1
            hold=bool(lease["halted"] or elapsed>=lease["hard"]-EXIT_S or elapsed>at+LIMIT_S)
            return dict(reserved=idx,results=dict(counts),exported_slots=last+1,elapsed_s=elapsed,
                        hard_deadline_utc=lease["utc"]+lease["hard"],usable_s=max(0,lease["hard"]-EXIT_S-elapsed),
                        hold=hold,export_due=elapsed-at>=TARGET_S or idx>last+1 and
                        (idx==len(self.slots) or self.slots[idx-1]["block"]!=self.slots[idx]["block"]),
                        inventory_closed=idx==len(self.slots)==last+1 and not hold)

if __name__=="__main__":
    design=build_plan()
    validate_plan(design)
    print(canonical(design).decode())
