"""E78 client of the CPU inference service: seeded requests for a fixed duration; every answer is compared with the local evaluation of the same model; per-request latency is recorded."""
import argparse,json,math,random,http.client,time
from pathlib import Path
def infer(w,x):return 1/(1+math.exp(-sum(a*b for a,b in zip(w,x+[1.]))))
a=argparse.ArgumentParser();a.add_argument('--seed',type=int,required=True);a.add_argument('--seconds',type=float,required=True)
args=a.parse_args()
w=json.loads(Path('/work/weights.json').read_text())
rng=random.Random(args.seed)
c=http.client.HTTPConnection('127.0.0.1',8080,timeout=10)
ok=bad=0;lat=[]
t0=time.perf_counter();end=t0+args.seconds
while time.perf_counter()<end:
    x=[rng.uniform(-1,1) for _ in range(4)];body=json.dumps(x).encode()
    s=time.perf_counter()
    c.request('POST','/predict',body,{'Content-Type':'application/json'})
    r=c.getresponse();data=r.read()
    lat.append(time.perf_counter()-s)
    want=int(infer(w,x)>=.5)
    if r.status==200 and json.loads(data).get('class')==want:ok+=1
    else:bad+=1
el=time.perf_counter()-t0
lat.sort()
def q(p):return lat[min(len(lat)-1,int(p*len(lat)))]*1000 if lat else 0.0
print('E78_RESULT n=%d seconds=%.3f rps=%.2f p50_ms=%.4f p99_ms=%.4f'%(len(lat),el,len(lat)/el,q(.5),q(.99)))
print('E5_CHECK n=%d ok=%d bad=%d'%(len(lat),ok,bad))
