"""An unprivileged x86-64 child sandbox. Deny only this child's connect or openat.
This exercises error attribution plumbing and does not run RuntimeGuard LSM hooks.
"""
import ctypes as c, errno, json, os, platform, socket, sys, time
def restrict(nr):
    if platform.machine()!='x86_64':raise RuntimeError('x86_64 fixture only')
    class Insn(c.Structure):
        _fields_=[('code',c.c_ushort),('jt',c.c_ubyte),('jf',c.c_ubyte),('k',c.c_uint)]
    class Program(c.Structure):
        _fields_=[('length',c.c_ushort),('filter',c.POINTER(Insn))]
    code=(Insn*4)(Insn(0x20,0,0,0),Insn(0x15,0,1,nr),Insn(6,0,0,0x50000|errno.EPERM),Insn(6,0,0,0x7fff0000))
    libc=c.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0) or libc.prctl(22,2,c.byref(Program(4,code)),0,0):
        raise OSError(c.get_errno(),'seccomp unavailable')
def run(mode,marker):
    assert mode in ('open','deny-open','connect','deny-connect')
    path='/tmp/device-fixture'
    net=mode.endswith('connect')
    if net:
        addr=socket.gethostbyname('witness')
        sock=socket.socket()
        sock.settimeout(2)
    else:
        with open(path,'wb') as f:f.write(b'fixture')
    result={'op':mode,'mechanism':'seccomp-test-only','pid':os.getpid(),'cgroup':os.stat('/sys/fs/cgroup').st_ino,
            'marker':marker,'target':32181 if net else path}
    if mode.startswith('deny'):restrict(42 if net else 257)
    result['start']=time.monotonic_ns()
    try:
        if net:
            sock.connect((addr,32181))
            sock.sendall(marker.encode())
            assert sock.recv(3)==b'ack'
        else:
            lib=c.CDLL(None,use_errno=True)
            fd=lib.openat(-100,path.encode(),os.O_RDONLY)
            if fd<0:raise OSError(c.get_errno(),'fixture.openat')
            with os.fdopen(fd,'rb') as f:assert f.read()==b'fixture'
        result['errno']=0
    except OSError as e:result['errno']=e.errno
    result['end']=time.monotonic_ns()
    return result
if __name__=='__main__':print(json.dumps(run(*sys.argv[1:])))
