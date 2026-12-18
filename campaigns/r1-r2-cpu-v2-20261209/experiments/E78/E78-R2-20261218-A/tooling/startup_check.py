"""Read-only pre-enrollment of the original agent, strictly outside any trial."""
import json,time,hashlib
from policy_s import clean_snapshot,continuity,require
from arm_scope import commit,utc
def stable(read,record,*,clock=time.monotonic,pause=time.sleep,limit=145):
    start=clock()
    first=None
    while clock()-start<limit:
        snapshot,agent,boot,reason=read()
        record(dict(utc=utc(),snapshot=snapshot,agent=agent,boot=boot,reason=reason))
        if snapshot is not None:
            clean_snapshot(snapshot)
            require(snapshot['boot']==boot and agent['ready'],'mismatched identity')
            if first:
                a,m=first
                require(a==agent,'agent changed during stability check')
                continuity(m,snapshot)
                return agent,snapshot
            first=agent,snapshot
            pause(6)
        else:
            require(first is None,'lost agent after first snapshot')
            pause(3)
    raise RuntimeError('pre-enrollment deadline')
def transient(stderr):
    """Worker maps read right after a boot: LSM programs or maps may still be linking.
    The reader runs from standard input, so its traceback has no source text; match the
    assertion inside snapshot() as well as the source line when it is present."""
    return b'AssertionError' in stderr and (b'len(progs)==3' in stderr or b'in snapshot' in stderr)
def enroll(label):
    import setup as s
    def read():
        info=None
        boot=s.ssh(s.worker,'cat /proc/sys/kernel/random/boot_id').stdout.decode().strip()
        require(s.ssh(s.worker,'uname -r').stdout.strip()==b'6.8.0-1064-azure','kernel')
        try:info=s.identity()
        except (KeyError,ValueError,IndexError):return None,None,boot,'original pod pending'
        if not info['ready']:return None,info,boot,'not ready'
        require(info['image']==s.original['agent'],'different original deployment')
        proc=s.ssh(s.worker,'sudo -n python3 -B - maps',body=(s.here/'worker.py').read_bytes(),check=False)
        if proc.returncode:
            if transient(proc.stderr):
                return None,info,boot,'LSM programs or maps not yet linked'
            raise ValueError('worker map read error')
        return json.loads(proc.stdout),info,boot,'snapshot'
    path=s.here/'pre-enrollment'/label
    path.mkdir(parents=True,exist_ok=False)
    return stable(read,lambda obj:commit(path/(str(time.monotonic_ns())+'.json'),obj))
def stage_checked():
    import setup
    from launch import stage
    from restore_scope import before
    a,one=enroll('before')
    stage('original-ready')
    before()
    stage('templates')
    select=setup.select
    def start_revision(arm,mode=None):
        require(arm=='revision','unexpected stage')
        b,two=enroll('after-runtime')
        require(a==b,'original pod changed')
        continuity(one,two)
        stage('original-stable')
        return select(arm,mode)
    setup.select=start_revision
    try:setup.stage()
    finally:setup.select=select
