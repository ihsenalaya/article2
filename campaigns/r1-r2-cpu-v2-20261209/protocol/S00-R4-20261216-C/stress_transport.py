import clock_source as clocks,json,concurrent.futures as cf,time
def worker(i):
    start=time.monotonic()
    t=dict(boot=clocks.kernel_boot(),clock_origin=clocks.origin(5))
    t['initial_ns'],t['initial_mono_ns']=clocks.stamp()
    o=clocks.LeaseClock(t)
    reads=0
    peak=0
    prev=t['clock_origin']['seq']
    seqs=0
    while time.monotonic()-start<25:
        before=time.monotonic()
        o.elapsed()
        peak=max(peak,time.monotonic()-before)
        seq=o.last[0]['seq']
        seqs+=seq>prev
        prev=seq
        reads+=1
        time.sleep(.007)
    return dict(reader=i,reads=reads,advances=seqs,peak_read_s=round(peak,6))
with cf.ThreadPoolExecutor(4) as pool:
    print(json.dumps(list(pool.map(worker,range(4))),sort_keys=True,indent=2))
