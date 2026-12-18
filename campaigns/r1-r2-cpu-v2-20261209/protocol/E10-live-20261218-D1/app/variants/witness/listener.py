"""Prospective Linux worker receiver. No outgoing sockets or configurable commands.

The only accepted command-line argument is the public Ed25519 controller pin.
Use a dedicated non-root service account and a private authenticated stdio
transport. Never grant a new capability or run as root to make binding work.
"""
import ctypes
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import struct
import sys
import time

if __name__=="__main__":
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise SystemExit(75)
    folder=Path(__file__).resolve().parent
    if any(p.stat().st_mode & 0o022 or p.stat().st_uid!=0 or p.is_symlink()
           for p in (folder,folder/"collector.py",folder/"listener.py")):
        raise SystemExit(75)
    sys.path.insert(0,str(folder))
import collector as c

def sandbox():
    import resource
    c.need(os.geteuid()!=0 and os.getuid()==os.geteuid(),"unprivileged identity required")
    status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    c.need(all(int(status[k].strip(),16)==0 for k in ("CapEff","CapAmb","CapPrm","CapInh")),"unexpected capabilities")
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=ctypes.CDLL(None,use_errno=True)
    c.need(libc.prctl(38,1,0,0,0)==0 and libc.prctl(4,0,0,0,0)==0,"missing process isolation")

def clocks():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME),time.clock_gettime_ns(time.CLOCK_MONOTONIC)

def interface(sock):
    import fcntl
    def info(number):
        result=fcntl.ioctl(sock.fileno(),number,struct.pack("256s",b"cni0"))
        c.need(result[:5]==b"cni0\x00","device mismatch")
        return result
    flags=struct.unpack_from("H",info(0x8913),16)[0]
    c.need(flags&1 and not flags&8,"unavailable CNI bridge")
    def ipv4(number):
        r=info(number)
        c.need(struct.unpack_from("H",r,16)[0]==socket.AF_INET,"not IPv4")
        return socket.inet_ntoa(r[20:24])
    return dict(name="cni0",index=socket.if_nametoindex("cni0"),address=ipv4(0x8915),mask=ipv4(0x891b))

def counters():
    lines=[line.split() for line in Path("/proc/net/netstat").read_text().splitlines() if line.startswith("TcpExt:")]
    c.need(len(lines)==2 and len(lines[0])==len(lines[1]),"missing TCP accounting")
    data=dict(zip(*lines))
    return {name:int(data[name]) for name in c.TCP_COUNTS}

def identity(sock,state):
    c.need(sock.getsockname()==(state.plan["gateway"],state.plan["port"]) and
           sock.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==1 and
           sock.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,16).rstrip(b"\0")==b"cni0",
           "listener binding")
    return c.digest([c.digest(state.plan),state.interface,os.fstat(sock.fileno()).st_ino,state.listener])

def wait(state,files,until=None,*,advance=True):
    boot,mono=clocks()
    if advance:
        state.check_time(boot,mono)
    else:
        c.need(boot<state.deadline and mono>=state.last,"expired receive")
    left=state.deadline-boot
    if until is not None:
        left=min(left,until-mono)
    if left<=0:
        return []
    return select.select(files,[],[],min(left/1e9,.15))[0]

def instruction(state):
    data=bytearray()
    while len(data)<=c.MAX_MESSAGE:
        if not wait(state,[0]):
            continue
        chunk=os.read(0,min(4096,1+c.MAX_MESSAGE-len(data)))
        c.need(chunk,"controller closed")
        data.extend(chunk)
        if b"\n" in chunk:
            c.need(data.count(b"\n")==1 and data[-1]==10,"invalid command framing")
            return c.strict(bytes(data[:-1]))
    raise ValueError("oversized command")

def publish(packet):
    raw=c.wire(packet)+b"\n"
    c.need(len(raw)<=c.MAX_MESSAGE and os.write(1,raw)==len(raw),"short output")

def status(state,phase,**facts):
    publish(c.signed(state.key,c.STATUS,dict(phase=phase,nonce=state.hello["nonce"],**facts)))

def receive(state,sock):
    conn,peer=sock.accept()
    with conn:
        c.need(peer[0] in (state.plan["pod_ip"],state.plan["control_ip"]) and conn.getsockname()==
               (state.plan["gateway"],state.plan["port"]),"wrong peer")
        conn.setblocking(False)
        _,start=clocks()
        deadline=start+1_000_000_000
        buf=bytearray()
        while True:
            if not wait(state,[conn],deadline,advance=False):
                c.need(clocks()[1]<deadline,"incomplete marker")
                continue
            chunk=conn.recv(66-len(buf))
            if not chunk:
                break
            buf.extend(chunk)
            c.need(len(buf)<=65,"unexpected payload")
        boot,mono=clocks()
        # The framing wait sampled the live clock while receiving the marker.
        # Keep the actual accept instant, never substitute the end of the read.
        return peer[0],bytes(buf),start,mono,boot

def run(state):
    plan=instruction(state)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        state.setup(plan,interface(listener),*clocks())
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"cni0\x00")
        listener.bind((state.plan["gateway"],state.plan["port"]))
        listener.setblocking(False)
        baseline=counters()
        opened=clocks()
        listener.listen(4)
        state.start(identity(listener,state),baseline,*opened)
        status(state,"listening",plan_sha256=c.digest(state.plan),listener=state.identity,
               open_ns=state.open_ns)
        while state.phase!="drain":
            if not wait(state,[listener]):
                continue
            event=receive(state,listener)
            state.receive(*event)
            if state.phase=="reveal":
                status(state,"before-received",observation=state.observed["before"])
                publish(state.reveal(instruction(state),*clocks()))
            elif state.phase=="target":
                status(state,"target-received",observation=state.observed["target"])
        until=state.observed["after"]["received_ns"]+c.GRACE_NS
        while clocks()[1]<until:
            c.need(not wait(state,[listener],until),"unexpected late marker")
        c.need(not select.select([listener],[],[],0)[0],"unread listener backlog")
        window=state.close_window(identity(listener,state),interface(listener),counters(),*clocks())
    status(state,"drained",window=window)
    publish(state.finish(instruction(state),*clocks()))

def main():
    c.need(len(sys.argv)==2 and c.match(c.HASH,sys.argv[1]),"one public pin required")
    sandbox()
    signal.alarm(c.ABS_MAX_NS//1_000_000_000)
    os.set_blocking(1,False)
    key=c.ed25519.Ed25519PrivateKey.generate()
    boot,mono=clocks()
    hello=dict(witness_public=c.public(key),nonce=secrets.token_hex(32),
               boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               boottime_ns=boot,monotonic_ns=mono)
    state=c.Receiver(key,sys.argv[1],hello)
    publish(c.signed(key,c.STATUS,hello))
    run(state)

if __name__=="__main__":
    try:
        main()
    except Exception:
        os.write(2,b"witness held\n")
        sys.exit(75)
