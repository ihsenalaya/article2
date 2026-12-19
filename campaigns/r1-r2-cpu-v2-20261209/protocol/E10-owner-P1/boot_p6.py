"""R2.14 P6 initial state reading. Extracted functions from the two
Windows observers. Imports and module alias are local for offline replay.
Resource and confidential platform identity checks remain in the private
transport on every fetch. This module contains no cloud adapter.
"""
import datetime
import json
import math
import re
import sys
import time

shared=sys.modules[__name__]

OFF='PowerState/deallocated'

LIVE={'PowerState/'+code for code in ('starting','running','stopping','stopped','deallocating')}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def stamp(t):
    return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')

class MissingPowerState(ValueError):
    """Only for a structurally valid view containing no power entry."""

def power_code(statuses):
    require(type(statuses) is list, "malformed status list")
    result=[]
    nonpower=set()
    for entry in statuses:
        require(type(entry) is dict and type(entry.get("code")) is str, "malformed view entry")
        code=entry["code"]
        if code in LIVE|{OFF}:
            result.append(code)
            continue
        # A known provisioning status can be present without a power code.
        # Unknown families, malformed power entries and duplicates are fatal.
        require(re.fullmatch(r"ProvisioningState/[A-Za-z][A-Za-z0-9._-]*",code)
                and not nonpower, "invalid or ambiguous instance status")
        nonpower.add(code)
    if not result:
        raise MissingPowerState("no instance power code")
    require(len(result)==1,"ambiguous instance power code")
    return result[0]

def retry_initial(fetch,pulse,report,request,pin,clock=time):
    """Called after a missing code only. Both clocks are local to Windows.
    One immutable start intent bounds all reads, including separate consumers.
    No software state, permit or release receipt can come from an empty read.
    """
    raw=request.read_bytes()
    marker=json.loads(raw)
    require(marker["pin"]==pin and all(type(marker[k]) in (int,float) and math.isfinite(marker[k])
            for k in ("request_tick","request_utc")) and
            marker["at"]==stamp(marker["request_utc"]), "different startup marker")
    def remaining():
        pulse()
        require(request.read_bytes()==raw, "changed startup marker")
        mono=clock.monotonic()-marker["request_tick"]
        utc=clock.time()-marker["request_utc"]
        require(mono>=0 and utc>=-5 and abs(mono-utc)<=5,"startup clock disagreement")
        left=60-max(utc,mono)
        if not 0<left<=60:
            raise TimeoutError("instance view absent for startup window")
        return left
    for attempt in range(1,42):
        left=remaining()
        report("unconfirmed-boot-read",attempt=attempt)
        clock.sleep(min(1.5,left))
        left=remaining()
        try:
            value=fetch(left)
        except MissingPowerState:
            continue
        remaining()
        return value
    raise TimeoutError("initial status read limit")

def first_view(fetch,guard,log,request,pin,clock=time):
    # The Linux queue allows 91 s. The retry deadline is shared with the
    # independent Windows watcher and expires 60 s after the start intent.
    guard()
    try:
        view=fetch("view")
    except shared.MissingPowerState:
        return shared.retry_initial(lambda left:fetch("view",timeout=left),
                                   guard,log,request,pin,clock)
    guard()
    return view
