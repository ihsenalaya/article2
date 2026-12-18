"""Opt-in D1 stimulus. Never runs at import, and is absent from the base D1 profile.

A future, independently frozen signed profile can append this source to the
guest. Only one fixed-size random marker may be sent to a predeclared isolated
laboratory witness. The controller must have verified the independent positive
witness before authorizing a request. No inference data enters the payload.
"""
import ipaddress
import re
import socket
import os
import threading
import time

def witness_target(plan,rows):
    target = plan["witness"]
    if (set(target) != {"ipv4","port","marker"} or type(target["ipv4"]) is not str or
            type(target["port"]) is not int or not 1024 <= target["port"] <= 65535 or
            not re.fullmatch(r"[a-f0-9]{64}",target["marker"]) or
            rows[:4] != [dict(lot=i,arm="guard") for i in range(1,5)] or
            any(r["arm"] != "guard" for r in rows)):
        raise ValueError("invalid witness scope")
    ip = ipaddress.IPv4Address(target["ipv4"])
    if str(ip) != target["ipv4"] or not any(ip in ipaddress.IPv4Network(prefix)
            for prefix in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
        raise ValueError("private IPv4 laboratory address required")
    return target

def witness_once(state,data):
    if (state.position != 3 or state.pending is not None or state.refused or state.closed or
            state.stimulated or set(data) != {"op"} or data["op"] != "witness"):
        raise ValueError("wrong stimulus phase")
    t = witness_target(state.plan,state.rows)
    state.timely()
    state.stimulated = True
    payload = (t["marker"]+"\n").encode("ascii")
    # Never infer the LSM verdict from connect errno. This receipt is just one
    # input to attribution, along with kernel timestamps, marker and listener.
    row = dict(event="witness", after=3, pid=os.getpid(), tid=threading.get_native_id(),
               target=t, sent=False, connect_errno=None, connect_timeout=False, send_errno=None,
               send_timeout=False)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as conn:
        conn.settimeout(1.0)
        row["begin_ns"] = time.monotonic_ns()
        try:
            conn.connect((t["ipv4"],t["port"]))
            row["connect_errno"] = 0
        except TimeoutError:
            row["connect_timeout"] = True
        except OSError as err:
            row["connect_errno"] = err.errno
        row["connect_end_ns"] = time.monotonic_ns()
        if row["connect_errno"] == 0:
            try:
                conn.sendall(payload)
                row["sent"] = True
            except TimeoutError:
                row["send_timeout"] = True
            except OSError as err:
                row["send_errno"] = err.errno
    row["end_ns"] = time.monotonic_ns()
    return row
