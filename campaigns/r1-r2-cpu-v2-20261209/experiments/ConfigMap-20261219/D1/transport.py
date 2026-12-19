"""Private CPU transport. Existing SSH aliases, strict pinned keys, no agent forwarding."""
import os, time, socket, threading, shlex, hashlib
from pathlib import Path
import paramiko

HERE=Path(__file__).resolve().parent
LAB=Path(os.environ["D1_LAB"])
BUILD=LAB / "s-r2-offline-20261216/all/bin"
PILOT="runtimeguard-pilot"
A="runtimeguard-worker-a"
B="runtimeguard-worker-b"
CP="runtimeguard-control-plane"
allowed=(PILOT,A,B,CP)
K='./bin/kubectl --kubeconfig=.kube/runtimeguard-campaign --request-timeout=110s '
config=paramiko.SSHConfig.from_path(str(LAB/'ssh_config'))
known=paramiko.HostKeys(str(LAB/'known_hosts'))
conn={}
lock=threading.RLock()

def connect(host):
    if host not in allowed:raise ValueError("foreign host")
    with lock:
        if host in conn and conn[host].is_active() and conn[host].is_authenticated():
            return conn[host]
        if host in conn:
            conn.pop(host).close()
        dest=config.lookup(host)['hostname']
        sock=(socket.create_connection((dest,22),12) if host==PILOT else
              connect(PILOT).open_channel('direct-tcpip',(dest,22),('127.0.0.1',0),timeout=15))
        t=paramiko.Transport(sock)
        try:
            t.get_security_options().key_types=('ssh-ed25519',)
            t.start_client(timeout=15)
            if not known.check(host,t.get_remote_server_key()):raise ValueError('host key '+host)
            t.auth_publickey('rgpilot',paramiko.Ed25519Key.from_private_key_file(str(LAB/'access')))
            if not t.is_authenticated():raise RuntimeError('SSH authentication incomplete')
            t.set_keepalive(15)
        except BaseException:
            t.close()
            raise
        conn[host]=t
        return t

def channel(host,cmd,timeout=100):
    ch=connect(host).open_session(timeout=20)
    try:
        ch.settimeout(timeout)
        ch.exec_command(cmd)
    except BaseException:
        ch.close()
        raise
    return ch

def ssh(host,cmd,body=None,timeout=100,*,measurement=False):
    ch=channel(host,cmd,timeout)
    try:
        start=time.monotonic()
        if body:ch.sendall(body)
        ch.shutdown_write()
        out=bytearray()
        err=bytearray()
        while True:
            if ch.recv_ready():out.extend(ch.recv(131072))
            elif ch.recv_stderr_ready():err.extend(ch.recv_stderr(65536))
            elif ch.exit_status_ready() and (ch.eof_received or ch.closed):
                # Remote exit status can precede the last data. Drain both
                # streams through EOF or channel close, then check once more.
                if not ch.recv_ready() and not ch.recv_stderr_ready():break
            else:time.sleep(.02)
            if time.monotonic()-start>timeout:raise TimeoutError(host)
        rc=ch.recv_exit_status()
        if measurement:
            return dict(rc=rc,stdout=bytes(out),stderr=bytes(err))
        if rc:
            if os.environ.get('D1_PRIVATE'):
                (Path(os.environ['D1_PRIVATE'])/('stderr-'+str(time.time_ns()))).write_bytes(err)
            raise RuntimeError(f'{host} SSH command rc={rc}')
        return bytes(out)
    finally:ch.close()

def kub(cmd,body=None,timeout=100):
    return ssh(PILOT,K+cmd,body,timeout)

_INSTALL = """
import hashlib, os, shutil, sys, tempfile
from pathlib import Path
target = Path(sys.argv[1])
expected = sys.argv[2]
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as src:
        for chunk in iter(lambda: src.read(1048576), b''):
            h.update(chunk)
    return h.hexdigest()
fp = tempfile.NamedTemporaryFile(dir=target.parent, prefix='.a3-', delete=False)
stage = Path(fp.name)
try:
    with fp:
        shutil.copyfileobj(sys.stdin.buffer, fp)
        fp.flush()
        os.fsync(fp.fileno())
    if digest(stage) != expected:
        raise IOError('incoming digest mismatch')
    stage.chmod(0o755)
    os.replace(stage, target)
    print(digest(target))
finally:
    stage.unlink(missing_ok=True)
"""

def send(host,local_path,remote_path,root=False):
    mode='sudo -n ' if root else ''
    data=Path(local_path).read_bytes()
    target=shlex.quote(str(remote_path))
    expected=hashlib.sha256(data).hexdigest()
    digest=ssh(host,f'{mode}python3 -IBc {shlex.quote(_INSTALL)} {target} {expected}',data,200)
    if digest.decode().strip()!=expected:raise RuntimeError('installed digest mismatch on '+host)

def close():
    with lock:
        for t in reversed(list(conn.values())):t.close()
        conn.clear()
