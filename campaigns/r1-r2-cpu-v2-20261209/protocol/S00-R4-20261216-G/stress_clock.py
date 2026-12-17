"""Offline concurrency stress of DrvFS read access with the Windows clock service."""
import json, os, sys, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import clock_source as clocks

def test(stream):
    seen=reads=0
    start=time.monotonic()
    prior=None
    worst=0
    for _ in range(3000):
        if time.monotonic()-start>=25:break
        before=time.monotonic()
        sample=clocks.read_sample()
        worst=max(worst,time.monotonic()-before)
        if prior is not None:
            clocks.elapsed_ns(prior,sample)
            if sample['seq']>prior['seq']:seen+=1
        prior=sample
        reads+=1
        time.sleep(.005)
    return dict(reader=stream,reads=reads,advances=seen,peak_read_s=round(worst,6))

if __name__=='__main__':
    with ThreadPoolExecutor(max_workers=4) as readers:
        results=list(readers.map(test,range(4)))
    if not all(r['reads']>=50 and r['advances']>=10 for r in results):raise ValueError('insufficient samples')
    print(json.dumps(results,sort_keys=True,indent=2))
