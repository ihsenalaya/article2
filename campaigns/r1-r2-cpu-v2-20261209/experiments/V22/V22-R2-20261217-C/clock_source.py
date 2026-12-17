"""One fixed host clock pair for the lifetime of a controller lease. No cloud API."""
import hashlib
import json
import os
import re
import time
from pathlib import Path

NS=1_000_000_000
TOLERANCE_NS=5*NS
STALE_NS=2*NS
SOURCE='win-precise-tick64-v1'
HOST_SCRIPT=Path(__file__).with_name('host_clock.ps1')

def require(ok,why):
    if not ok: raise ValueError(why)

def kernel_boot():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()

def stamp():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME),time.monotonic_ns()

def validate_sample(s):
    require(s['source']==SOURCE and re.fullmatch('[a-f0-9]{32}',s['channel']),'unknown clock channel')
    require(all(type(s[k]) is int and s[k]>=0 for k in ('utc_ns','tick_ns','active_ns','span_ns','seq')),'invalid sample')
    require(s['fault']=='' and s['span_ns']<=50_000_000,'host clock failure')
    return s

def read_sample():
    src=Path(os.environ['RG_S_HOST_CLOCK'])
    require(src.is_absolute() and src.name=='clock.json','clock endpoint')
    before=time.monotonic_ns()
    # Read a bounded snapshot of the append-only stream. Replacing clock.json on
    # NTFS can cause transient DrvFS permission errors, even during lstat.
    # An incomplete trailing line has no commit marker. No fallback to old files.
    path=src.parent/'samples.csv'
    metadata=src.parent/'meta.json'
    require(not path.is_symlink() and not metadata.is_symlink(),'linked stream')
    raw=metadata.read_bytes()
    meta=json.loads(raw)
    with path.open('rb') as f:
        initial=f.readline()
        require(initial.strip()==b'seq,utc_ns,tick_ns,active_ns,span_ns,delta_ns,suspend_ns,gap_ns,fault','trace schema')
        size=f.seek(0,2)
        start=max(len(initial),size-1024)
        f.seek(start)
        tail=f.read(size-start)
    require(raw==metadata.read_bytes(),'channel changed mid-read')
    require(b'\n' in tail,'no complete clock record')
    line=tail.rsplit(b'\n',1)[0].rsplit(b'\n',1)[-1].rstrip(b'\r')
    fields=line.decode('ascii').split(',')
    require(len(fields)==9,'invalid clock record')
    seq,w,t,a,span,delta,suspend,gap=map(int,fields[:8])
    require(abs(delta)<=TOLERANCE_NS and abs(suspend)<=NS and 0<=gap<=TOLERANCE_NS,'clock trace veto')
    s=validate_sample(dict(source=meta['source'],channel=meta['channel'],seq=seq,utc_ns=w,
                           tick_ns=t,active_ns=a,span_ns=span,fault=fields[8]))
    require(time.monotonic_ns()-before<=STALE_NS and abs(time.time_ns()-s['utc_ns'])<=STALE_NS,'stale host clock')
    require(not (src.parent/'end.json').exists(),'clock service stopped')
    return s

def origin(seconds):
    base=Path(os.environ['RG_S_HOST_CLOCK']).parent
    meta=json.loads((base/'meta.json').read_bytes())
    require(meta['sha256']==hashlib.sha256(HOST_SCRIPT.read_bytes()).hexdigest(),'host sampler drift')
    require(meta['source']==SOURCE and 100<=meta['period_ms']<=500,'host sampler cadence')
    first=read_sample()
    for _ in range(25):
        time.sleep(0.05)
        s=read_sample()
        if s['seq']>first['seq']:break
    else: raise ValueError('host clock not advancing')
    require(s['seq']>0 and s['channel']==meta['channel']==first['channel'],'clock switched at admission')
    require(s['utc_ns']>first['utc_ns'] and s['tick_ns']>first['tick_ns'],'clock regression')
    with (base/'samples.csv').open() as f:
        next(f)
        initial=next(f).split(',')
    require(initial[0]=='0' and int(initial[1])<=s['utc_ns'] and int(initial[2])<=s['tick_ns'],'invalid service start')
    used=max(s['utc_ns']-int(initial[1]),s['tick_ns']-int(initial[2]))
    require(meta['seconds']*NS>=used+(seconds+30)*NS,'host service horizon too short')
    return s

def elapsed_ns(first,now):
    validate_sample(first)
    validate_sample(now)
    require(now['channel']==first['channel'] and now['seq']>=first['seq'],'clock replaced or regressed')
    wall=now['utc_ns']-first['utc_ns']
    ticks=now['tick_ns']-first['tick_ns']
    active=now['active_ns']-first['active_ns']
    require(min(wall,ticks,active)>=0 and abs(wall-ticks)<=TOLERANCE_NS,'clock discontinuity')
    require(abs(ticks-active)<=NS,'host suspension')
    return wall,ticks

class LeaseClock:
    """Compare UTC and inclusive ticks on Windows. Local boot and suspension remain vetoes."""
    def __init__(self,lease):
        self.lease=lease
        self.last=None
    def elapsed(self):
        t=self.lease
        require(t['boot']==kernel_boot(),'controller reboot')
        s=read_sample()
        wall,ticks=elapsed_ns(t['clock_origin'],s)
        boot,mono=stamp()
        elapsed_boot=boot-t['initial_ns']
        elapsed_mono=mono-t['initial_mono_ns']
        require(min(elapsed_boot,elapsed_mono)>=0 and abs(elapsed_boot-elapsed_mono)<=NS,'controller suspension')
        if self.last is not None:
            prev,local=self.last
            dw,db=elapsed_ns(prev,s)
            require(max(dw,db,mono-local)<=TOLERANCE_NS,'lost supervision')
            require(s['seq']>prev['seq'] or s==prev,'reused clock sequence')
        self.last=s,mono
        return wall/NS,ticks/NS

def drift_bound(s,period=300):
    """Independent read of the host trace over the last block. Never infer acquisition progress."""
    import csv
    path=Path(os.environ['RG_S_HOST_CLOCK']).parent/'samples.csv'
    # Even at 100 ms cadence the last 2 MiB contain a complete 300 second window.
    with path.open('rb') as stream:
        size=stream.seek(0,2)
        offset=max(0,size-2097152)
        stream.seek(offset)
        stream.readline()
        lines=stream.read().splitlines(keepends=True)
    offsets=[]
    prev=None
    for line in lines:
        if not line.endswith(b'\n'):continue
        row=next(csv.reader([line.decode('ascii')]))
        seq,w,b,a,span,delta,suspend,gap=map(int,row[:8])
        if seq>s['seq']:break
        if b<s['tick_ns']-period*NS:continue
        require(len(row)==9 and not row[8] and 0<=span<=50_000_000 and 0<=gap<=TOLERANCE_NS,'unsafe host trace')
        if prev is not None:
            require(seq==prev[0]+1 and 0<b-prev[1]<=TOLERANCE_NS and 0<w-prev[2]<=TOLERANCE_NS,'host trace gap')
        offsets.append(w-b)
        prev=(seq,b,w)
    require(len(offsets)>=2 and prev==(s['seq'],s['tick_ns'],s['utc_ns']),'missing headroom evidence')
    # 50 ms for quantization and the measured bracketing allowance.
    return max(offsets)-min(offsets)+50_000_000
