"""Read-only local endurance of the actual delivery path. No lease, network or workflow."""
import csv,json,os,sys,time
from pathlib import Path
import clock_source as clocks

def run(report):
    base=Path(os.environ['RG_S_HOST_CLOCK']).parent
    t=dict(boot=clocks.kernel_boot(),clock_origin=clocks.origin(5))
    t['initial_ns'],t['initial_mono_ns']=clocks.stamp()
    observer=clocks.LeaseClock(t)
    meta=json.loads((base/'meta.json').read_text())
    first_fault=None
    last_block=-1
    max_error=0
    stop=time.monotonic()+meta['seconds']+15
    with report.open('x') as raw:
        out=csv.writer(raw,lineterminator='\n')
        out.writerow(['wsl_utc_ns','host_seq','host_elapsed_s','host_ticks_s','width_s','block_margin_s','fault'])
        while time.monotonic()<stop:
            if (base/'end.json').exists():break
            wall=boot=width=bound=seq=None
            reason=''
            try:
                wall,boot=observer.elapsed()
                s=observer.last[0]
                seq=s['seq']
                width=abs(wall-boot)
                max_error=max(max_error,width)
                if int(boot//300)>last_block:
                    bound=5-width-clocks.drift_bound(s)/clocks.NS
                    clocks.require(bound>0,'insufficient block clock headroom')
                    last_block=int(boot//300)
            except Exception as exc:
                reason=type(exc).__name__+': '+str(exc)[:70]
                if not first_fault:first_fault=reason
            out.writerow([time.time_ns(),seq,wall,boot,width,bound,reason])
            raw.flush()
            time.sleep(1)
    end=json.loads((base/'end.json').read_text()) if (base/'end.json').exists() else None
    status=dict(peak_observed_discrepancy_s=max_error,first_fault=first_fault,last_block=last_block,
                sampler_closed=bool(end),sampler_fault=None if not end else end['fault'])
    report.with_suffix('.end.json').write_text(json.dumps(status,indent=2)+'\n')

if __name__=='__main__':run(Path(sys.argv[1]))
