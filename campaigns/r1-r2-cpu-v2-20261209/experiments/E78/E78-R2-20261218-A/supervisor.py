"""Linux process guard for a single child. Adapters are injected. No cloud commands."""
import fcntl,os,signal,subprocess,time
from pathlib import Path
from dataclasses import dataclass

def uptime():return time.clock_gettime(time.CLOCK_BOOTTIME)

@dataclass(frozen=True)
class Limits:
    wall:float
    boot:float
    idle:float
    cutoff:float=19800
    tolerance:float=5
    clock:object=None
    def elapsed(self):
        if self.clock is not None:return self.clock.elapsed()
        return time.time()-self.wall,uptime()-self.boot
    def veto(self,wall,boot,last):
        if min(wall,boot)<0 or abs(wall-boot)>self.tolerance:return 'clock'
        if max(wall,boot)>=self.cutoff:return 'deadline'
        if boot-last>=self.idle:return 'stalled'
        return None

class Stop(Exception):pass

def locked(path):
    stream=path.open('a')
    try:fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BaseException:
        stream.close()
        raise
    return stream

def monitor(lock,limits,owner,argv,progress,restore,release,confirm,*,poll=1,grace=60,retries=3,pre_release=None):
    """Call before the reservation step. Owner returns a unique lease ID or None.
    Progress returns a monotonically increasing count of durable acquisition stages.
    Git pushes do not increment the count. Release and confirmation must be idempotent.
    """
    with locked(lock):
        if owner() is not None:raise Stop('lease already active')
        wall,boot=limits.elapsed()
        if limits.veto(wall,boot,boot):raise Stop('invalid clock or deadline')
        last=boot
        mark=progress()
        child=None
        try:
            child=subprocess.Popen(argv,start_new_session=True,stdin=subprocess.DEVNULL)
            while True:
                code=child.poll()
                wall,boot=limits.elapsed()
                current=progress()
                if current<mark:raise Stop('progress regression')
                if current>mark:mark,last=current,boot
                fault=limits.veto(wall,boot,last)
                if fault:raise Stop(fault)
                if code is not None:
                    if code:raise Stop('controller exit '+str(code))
                    return
                time.sleep(poll)
        finally:
            # Only the dedicated process group created above can be signalled.
            if child is not None:
                try:os.killpg(child.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:child.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            lease=owner()
            if lease is not None:
                try:
                    if pre_release:pre_release(lease)
                    restore(lease)
                finally:
                    error=None
                    for _ in range(retries):
                        if owner()!=lease:raise Stop('lease changed')
                        try:
                            release(lease)
                            if confirm(lease) is True:break
                        except Exception as exc:error=exc
                    else:raise Stop('release unconfirmed') from error
