"""Fail-closed acquisition checks shared by the WSL controller and its existing child.
Local reads only. Never write into a Windows watcher or delay deallocation.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import time

NET=Path(__file__).resolve().parents[1]
TIMERS={"watch.tick":90,"heartbeat":120}
WINDOW_STOP=("admission.stop","stop","retiring.json","off.json","unconfirmed.json",
             "never.json","not-started.json")
LOCAL_STOP=("finish","stop","off","driver.rc","owner-closed","admissions-closed.json")
EARLY_EXIT=110
SLOT=re.compile(r"(?:N1-Q-violation-01|D1-F-violation-(?:0[1-9]|10))")


class Stopped(RuntimeError):
    pass


def need(test,why):
    if not test:
        raise Stopped(why)


def present(path):
    # A broken symlink, inaccessible marker or unreadable directory cannot grant admission.
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def regular(file):
    info=file.lstat()
    need(stat.S_ISREG(info.st_mode),"indirect observation")
    return info


def read(path):
    need(0<regular(path).st_size<=65536,"missing observation")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def create(path,record):
    data=json.dumps(record,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    fd=os.open(path,os.O_WRONLY|os.O_EXCL|os.O_CREAT,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if os.name=="posix":
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def pin(cfg):
    value=dict(role=cfg["role"],vm=cfg["resource_id"],vm_id=cfg["vm_id"],tags=cfg["tags"],
               start=cfg["start"],expires=cfg["expires"],deadline=cfg["deadline"])
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def roots(net,d):
    gpu=net/"window/gpu"
    return (("cpu",net/"bench/witness-state",gpu/"cpu-config.json"),
            ("gpu",gpu/"watch-state",gpu/"watch-state/config.json"))


def stop_check(net,d):
    for role,root,markers in [("owner",d,LOCAL_STOP)]+[(r,p,WINDOW_STOP) for r,p,_ in roots(net,d)]:
        need(stat.S_ISDIR(root.lstat().st_mode),role+" state unavailable")
        for marker in markers:
            need(not present(root/marker),role+"/"+marker)


def snapshot(net,d,clock):
    """Use the Windows-configured pins and the existing lease. No cloud API request."""
    stop_check(net,d)
    expected=read(d/"lease.json")
    now=clock.time()
    need(math.isfinite(now),"clock read")
    proof={}
    for role,root,config in roots(net,d):
        cfg=read(config)
        token=pin(cfg)
        need(cfg["role"]==role and cfg["start"]<=now<cfg["deadline"]-EARLY_EXIT and
             cfg["deadline"]<=cfg["expires"]-900,role+" deadline")
        issued=read(root/"start-request")
        seen=read(root/"observed.json")
        ready=read(root/"ready.json")
        need(seen["pin"]==ready["pin"]==issued["pin"]==token and ready["role"]==role
             and seen["status"] in ("PowerState/starting","PowerState/running")
             and ready["deadline"]==cfg["deadline"] and ready["expires"]==cfg["expires"],
             role+" watcher scope")
        if role=="cpu":
            pair=read(root/"witness-ready.json")
            need(pair["ready"] is True and pair["role"]==role and pair["pin"]==token and
                 read(root/"supervisor/owner.json")["cpu"]==token and
                 cfg["start"]<=expected["start"] and cfg["deadline"]>=expected["deadline"],
                 "CPU ownership")
        else:
            need(cfg["resource_id"].split("/")[-1]==expected["name"] and
                 all(cfg[k]==expected[k] for k in ("start","expires","deadline")),"GPU ownership")
        ticks={}
        for filename,limit in TIMERS.items():
            stamp=regular(root/filename).st_mtime_ns
            need(abs(now-stamp/1e9)<limit,role+"/"+filename)
            ticks[filename]=stamp
        proof[role]=dict(pin=token,ticks=ticks,deadline=cfg["deadline"])
    # Required even after a successful long preflight.
    stop_check(net,d)
    return proof


def check(d,slot,stage,*,net=NET,clock=time):
    """A positive read never authorizes a later operation. A refusal is latched for this owner."""
    d=Path(d)
    need(SLOT.fullmatch(slot) and re.fullmatch("[a-z-]+",stage),"bad admission identity")
    receipt=dict(slot=slot,stage=stage,requested_ns=clock.time_ns(),sample_clear=False)
    path=d/"n1-run"/(slot+".guard-"+stage+".json")
    try:
        receipt["watchers"]=snapshot(net,d,clock)
        receipt["observed_ns"]=clock.time_ns()
        create(path,dict(receipt,sample_clear=True))
        # Never rely on a clear result obtained before the durable receipt.
        second=snapshot(net,d,clock)
        need(all(second[k]["pin"]==proof["pin"] for k,proof in receipt["watchers"].items()),"watcher changed")
        return True
    except Exception as exc:
        receipt["failed_ns"]=clock.time_ns()
        receipt["cause"]=str(exc) if isinstance(exc,Stopped) else type(exc).__name__
        # Do not signal owner/stop. The original owner must be able to restore before deallocation.
        for marker in (d/"admissions-closed.json",d/"n1-run"/(slot+".hold-"+stage+".json")):
            try:
                create(marker,receipt)
            except OSError:
                pass
        raise Stopped(receipt["cause"]) from exc


def child(d,stage):
    slot=os.environ.get("RG_E10_CYCLE","")
    need(SLOT.fullmatch(slot),"unknown cycle")
    ledger=read(d/slot)
    need(ledger["uid_slot"]==slot and (d/"n1-run"/(slot+".guard-before-spawn.json")).is_file(),
         "no parent launch receipt")
    check(d,slot,stage)
