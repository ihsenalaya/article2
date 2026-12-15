"""Private Azure QCPU timing. Supply the pre-authenticated lab SSH file and a new export path."""
import concurrent.futures as cf
import hashlib
import json
from pathlib import Path
import os
import secrets
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parents[1]/"scripts"
PILOT = "runtimeguard-pilot"
PEERS = {"runtimeguard-control-plane":"10.44.1.10",
         "runtimeguard-worker-a":"10.44.1.20","runtimeguard-worker-b":"10.44.1.21"}
HOSTS = [PILOT,*PEERS]
LOAD = dict(zip(HOSTS,[2,1,6,6]))
PHASES = ["idle-before","idle-during","idle-after","load-before","load-during","load-after"]


def require(test, label):
    if not test:
        raise RuntimeError(label)


def together(fn, args):
    with cf.ThreadPoolExecutor(4) as pool:
        return list(pool.map(fn,args))


def bursts(phase):
    return (3,35) if phase.endswith("-during") else (1,5)


def source(directory, phase, segment):
    result = {"reference":PILOT,"observations":[]}
    for node in PEERS:
        file = directory/f"{phase}-{segment}-{node}.jsonl"
        events = [json.loads(x) for x in file.read_bytes().splitlines()]
        on = phase=="load-during"
        result["observations"].append(dict(node=node,workload_created_before_probes=on,
                                         workload_created_after_probes=on,samples=events))
    return result


def collect(config,out,sockets):
    out.mkdir(mode=0o700)
    remote = "/var/tmp/qcpu-time-"+secrets.token_hex(8)
    files = [HERE/"node.py", SCRIPTS/"probe_private_clocks.py", SCRIPTS/"replay_private_clocks.py"]
    error = (out.parent/(out.name+".private.log")).open("xb")
    installed = set()
    listeners = []
    def ssh(n,cmd):
        return ["ssh","-F",str(config),"-T","-o","ControlMaster=auto","-o","ControlPersist=80",
                "-o","ControlPath="+str(sockets/n),"-o","ServerAliveInterval=10",
                "-o","ServerAliveCountMax=3",n,cmd]
    def call(n,cmd,body=b""):
        return sp.run(ssh(n,cmd),input=body,stdout=sp.PIPE,stderr=error,timeout=60,check=True).stdout
    def tool(args):
        return f"cd {remote} && exec python3 -Bu node.py "+args
    def prepare(n):
        call(n,"mkdir -m 700 "+remote)
        installed.add(n)
        for f in files:
            dest = remote+"/"+f.name
            data = f.read_bytes()
            actual = call(n,f"cat > {dest} && sha256sum {dest}",data)
            require(actual.split()[0].decode()==hashlib.sha256(data).hexdigest(),"Upload")
        for _ in range(25):
            meta = json.loads(call(n,tool("metadata")))
            require(meta["host"]==n,"Unexpected lab host")
            if "NTPSynchronized=yes" in meta["sync"]:
                return meta
            time.sleep(3)
        return meta

    def segment(phase,j,count):
        nonce = secrets.token_hex(16)
        def listen(n):
            endpoint = out.parent/f"{out.name}-{phase}-{j}-{n}.private"
            with endpoint.open("xb") as f:
                p = sp.Popen(ssh(n,tool(f"listen {PEERS[n]} {nonce}")),
                             stdin=sp.DEVNULL,stdout=f,stderr=error)
            listeners.append(p)
            deadline = time.monotonic()+12
            while not endpoint.read_bytes().endswith(b"\n"):
                require(time.monotonic()<deadline and p.poll() is None,"Listener unavailable")
                time.sleep(.025)
            return json.loads(endpoint.read_bytes())["port"]
        ports = dict(zip(PEERS,together(listen,PEERS)))
        def sample(n):
            file = out/f"{phase}-{j}-{n}.jsonl"
            cmd = tool(f"client {PEERS[n]} {ports[n]} {nonce} {count}")
            with file.open("xb") as f:
                sp.run(ssh(PILOT,cmd),stdin=sp.DEVNULL,stdout=f,stderr=error,check=True,timeout=75)
            require(len(file.read_bytes().splitlines())==24*count,"Incomplete export")
        together(sample,PEERS)
        print(phase,j,"exported",count*24*3,flush=True)

    def phase_run(phase):
        monitors = {}
        def launch(n):
            file = out/f"{phase}-{n}.jsonl"
            load = LOAD[n] if phase=="load-during" else 0
            with file.open("xb") as f:
                p = sp.Popen(ssh(n,tool(f"monitor {load}")),stdin=sp.PIPE,stdout=f,stderr=error)
            monitors[n] = p
            deadline=time.monotonic()+15
            while not file.stat().st_size:
                require(time.monotonic()<deadline and p.poll() is None,"Monitor unavailable")
                time.sleep(.05)
        def stop(n):
            p = monitors[n]
            p.communicate(input=b"stop\n",timeout=12)
            require(p.returncode==0,"Monitor exit")
        try:
            together(launch,HOSTS)
            segments,count = bursts(phase)
            for j in range(segments):
                segment(phase,j,count)
        finally:
            together(stop,list(monitors))
        # Replay the closed exchanges on the pilot, after completion of each phase.
        for j in range(segments):
            report = call(PILOT,tool("replay"),json.dumps(source(out,phase,j)).encode())
            with (out/f"{phase}-{j}-pilot.json").open("xb") as f:
                f.write(report)

    try:
        hosts = together(prepare,HOSTS)
        (out/"hosts.json").write_text(json.dumps(hosts,indent=2)+"\n")
        print("synchronization", [m["sync"] for m in hosts],flush=True)
        for phase in PHASES:
            phase_run(phase)
    finally:
        for p in listeners:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=10)
        def cleanup(n):
            names = " ".join(f.name for f in files)
            call(n,f"cd {remote} && rm -f -- {names} && cd /var/tmp && rmdir {remote}")
        together(cleanup,list(installed))
        error.close()


if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as s:
        collect(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).resolve(),Path(s))
