"""Non-billable host stability observation. Never launches a workload or adjusts a clock."""
import csv, hashlib, json, os, sys, time
from pathlib import Path
from datetime import datetime, timezone

NS = 1_000_000_000
bootpath = Path('/proc/sys/kernel/random/boot_id')
def stamp():
    t = time.clock_gettime_ns
    b = t(time.CLOCK_BOOTTIME)
    w = t(time.CLOCK_REALTIME)
    m = t(time.CLOCK_MONOTONIC)
    r = t(time.CLOCK_MONOTONIC_RAW)
    end = t(time.CLOCK_BOOTTIME)
    return w, (b + end) // 2, m, r, end - b

def probe(out, horizon=21600, period=1):
    os.umask(0o077)
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    signed_boot = bootpath.read_text().strip()
    w0, b0, m0, r0, span = stamp()
    metadata=dict(pid=os.getpid(),horizon_s=horizon,period_s=period,kernel=os.uname().release,
                  clocksource=Path('/sys/devices/system/clocksource/clocksource0/current_clocksource').read_text().strip(),
                  boot_hash=hashlib.sha256(signed_boot.encode()).hexdigest(),
                  start_utc=datetime.fromtimestamp(w0/NS,timezone.utc).isoformat(),
                  sampler_digest=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    (out/'probe.json').write_text(json.dumps(metadata,indent=2)+'\n')
    veto = None
    samples = 0
    peak = 0
    prevb, prevw = b0, w0
    tick = b0
    with (out/'samples.csv').open('x') as raw:
        writer=csv.writer(raw,lineterminator='\n')
        writer.writerow(['utc_ns','boot_ns','mono_ns','raw_ns','bracket_ns','wall_minus_boot_ns',
                         'boot_minus_mono_ns','mono_minus_raw_ns','gap_ns','fault'])
        while True:
            w,b,m,r,width=(w0,b0,m0,r0,span) if not samples else stamp()
            dw,db,dm,dr=w-w0,b-b0,m-m0,r-r0
            error=dw-db
            peak=max(peak,abs(error))
            reason=''
            if bootpath.read_text().strip()!=signed_boot: reason='reboot'
            elif b<prevb or w<prevw or abs(error)>5*NS: reason='clock'
            elif abs(db-dm)>NS: reason='suspend'
            elif max(b-prevb,w-prevw)>5*NS: reason='unsupervised'
            elif width>5_000_000: reason='read_latency'
            if reason and veto is None:
                veto=dict(fault=reason,index=samples,wall_ns=dw,boot_ns=db)
            writer.writerow([w,b,m,r,width,error,db-dm,dm-dr,b-prevb,reason])
            raw.flush()
            if samples%10==0 or reason:os.fsync(raw.fileno())
            samples+=1
            prevb,prevw=b,w
            if min(dw,db)>=horizon*NS or max(dw,db)>=(horizon+60)*NS:break
            tick=max(tick+period*NS,b+10_000_000)
            time.sleep(max(0,(tick-time.clock_gettime_ns(time.CLOCK_BOOTTIME))/NS))
    result=dict(samples=samples,veto=veto,wall_ns=dw,boot_ns=db,peak_abs_error_ns=peak,
                acceptable=veto is None and min(dw,db)>=horizon*NS)
    (out/'end.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result),flush=True)
    return 0 if result['acceptable'] else 1

if __name__=='__main__':sys.exit(probe(Path(sys.argv[1])))
