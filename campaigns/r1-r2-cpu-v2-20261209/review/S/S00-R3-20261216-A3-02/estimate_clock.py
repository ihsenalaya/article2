"""Operational headroom estimate only. No acquisition, policy or clock changes."""
import csv,os,time,json
from pathlib import Path
from reservation import BLOCK_SECONDS,uptime
from datetime import datetime,timezone
def check():
    r=Path(os.environ['R'])
    t=json.loads((r/'reservation.json').read_text())
    points=list(csv.DictReader((r/'clock-trend.csv').read_text().splitlines()))
    ticks=(uptime()-t['initial_ns'])/1e9
    wall=time.time()-t['epoch']
    now=wall-ticks
    estimates=[]
    for length in (BLOCK_SECONDS,2*BLOCK_SECONDS,3*BLOCK_SECONDS):
        p=min(points,key=lambda p:abs(wall-float(p['wall_s'])-length))
        duration=wall-float(p['wall_s'])
        estimates.append(round(now+(now-float(p['difference_s']))*BLOCK_SECONDS/duration,6))
    return dict(utc=datetime.now(timezone.utc).isoformat(),wall_s=round(wall,6),boot_s=round(ticks,6),difference_s=round(now,6),block_s=BLOCK_SECONDS,projected_s=estimates)
if __name__=='__main__':print(check())
