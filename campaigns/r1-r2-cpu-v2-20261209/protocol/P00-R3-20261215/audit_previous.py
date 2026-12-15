"""Report every timing exception in P00-R2 without modifying a source file."""
import csv,json,sys
from pathlib import Path
src=Path(__file__).resolve().parents[2]/'experiments/P/P00-R2-20261215'
out=csv.writer(sys.stdout,lineterminator='\n')
out.writerow(['slot','event','worker_span_ns','published_width_ns','intersected_width_ns'])
with (src/'analysis/events.csv').open() as f:
    for r in csv.DictReader(f):
        if r['usable_50ms']=='True':continue
        d=src/'records'/r['slot']
        data=json.loads((d/(r['event']+'.json')).read_bytes())
        phase=r['event'].split('-')[1]
        between=lambda name:map(json.loads,(d/(name+'.jsonl')).read_bytes().splitlines())
        upper=next(x['pilot_start'] for x in between('client') if x['label']==phase)
        lower=max(x['end'] for x in between('api') if x['end']<upper)
        width=min(int(r['pilot_upper_ns']),upper)-max(int(r['pilot_lower_ns']),lower)
        out.writerow([r['slot'],r['event'],data['end']-data['start'],r['width_ns'],width])
