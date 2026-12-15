"""On-VM timing instrumentation. Run only on the dedicated Azure CPU lab."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import signal
import subprocess as sp
import sys
import time

import probe_private_clocks as probe

M = time.monotonic_ns
original = probe.read_clock


def clock():
    t = original()
    t["raw_ns"] = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    t["end_ns"] = M()
    return t


def emit(data):
    print(json.dumps(data,separators=(",",":")),flush=True)


def metadata():
    status = sp.check_output(["timedatectl","show","-p","NTPSynchronized","-p","NTP"],text=True)
    return dict(kernel=platform.release(), host=platform.node(), cpus=os.cpu_count(),
                boot_hash=hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest(),
                clocksource=Path("/sys/devices/system/clocksource/clocksource0/current_clocksource").read_text().strip(),
                clock_namespace=os.readlink("/proc/self/ns/time"),
                resolution_ns=round(1e9*time.clock_getres(time.CLOCK_MONOTONIC)),
                sync=status.splitlines(),python=platform.python_version(),clock=clock())


def pressure():
    os.nice(10)
    signal.alarm(220)
    data = bytes(65536)
    while True:
        hashlib.sha256(data).digest()


def monitor(n):
    children = []
    try:
        for i in range(n):
            children.append(sp.Popen([sys.executable,"-B",__file__,"pressure"],stdin=sp.DEVNULL))
        time.sleep(1)
        emit({"begin":metadata(),"pressure_tasks":len(children)})
        origin = M()
        step = 20_000_000
        index = 0
        while M()-origin < 205_000_000_000:
            due = origin+index*step
            if select.select([sys.stdin],[],[],max(0,(due-M())/1e9))[0]:
                if sys.stdin.readline().strip() != "stop":
                    raise RuntimeError("Monitor disconnected")
                break
            a = M()
            utc = time.time_ns()
            raw = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
            b = M()
            row = dict(i=index,due=due,m=a,u=utc,r=raw,end=b)
            if index%50 == 0:
                row["cpu"] = list(map(int,Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
                row["active"] = sum(p.poll() is None for p in children)
                t = [M() for _ in range(129)]
                row["read_deltas_ns"] = [y-x for x,y in zip(t,t[1:])]
            emit(row)
            index += 1
        else:
            raise TimeoutError("Monitor deadline")
        emit({"end_state":metadata(),"active":sum(p.poll() is None for p in children)})
    finally:
        for p in children:
            p.terminate()
        for p in children:
            p.wait(timeout=5)


def client(ip,port,nonce,count):
    if platform.node()!="runtimeguard-pilot" or ipaddress(ip) not in probe.SUBNET:
        raise ValueError("Unexpected client or target")
    start = M()
    for burst in range(count):
        time.sleep(max(0,(start+burst*1_250_000_000-M())/1e9))
        # Preserve every line emitted by the original probe, including timeouts.
        class Output:
            def write(self, s):
                if s.strip():
                    event = json.loads(s)
                    event["burst"] = burst
                    sys.__stdout__.write(json.dumps(event,separators=(",",":"))+"\n")
                    sys.__stdout__.flush()
                return len(s)
            def flush(self):
                sys.__stdout__.flush()
        with contextlib.redirect_stdout(Output()):
            probe.measure(ip,int(port),nonce)


if __name__=="__main__":
    from ipaddress import ip_address as ipaddress
    probe.read_clock = clock
    mode,*args = sys.argv[1:]
    if mode=="listen":
        if ipaddress(args[0]) not in probe.SUBNET:
            raise ValueError("Not a lab address")
        probe.listen(*args)
    elif mode=="client":
        client(*args[:3],int(args[3]))
    elif mode=="monitor":
        monitor(int(args[0]))
    elif mode=="pressure":
        pressure()
    elif mode=="metadata":
        emit(metadata())
    elif mode=="replay":
        from replay_private_clocks import summarize
        emit(summarize(json.load(sys.stdin)))
