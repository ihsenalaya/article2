import json,time
for i in range(3):
 if i:time.sleep(60)
 a=time.monotonic_ns()
 b=time.time_ns()
 c=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
 d=time.monotonic_ns()
 print(json.dumps(dict(start_ns=a,utc_ns=b,raw_ns=c,end_ns=d)),flush=True)
