"""E5 client of the CPU inference service: seeded requests, every answer compared with the local evaluation of the same model."""
import argparse,json,math,random,http.client
from pathlib import Path
def infer(w,x):return 1/(1+math.exp(-sum(a*b for a,b in zip(w,x+[1.]))))
a=argparse.ArgumentParser();a.add_argument('--seed',type=int,required=True);a.add_argument('--mix',type=int,required=True);a.add_argument('--n',type=int,required=True)
args=a.parse_args()
w=json.loads(Path('/work/weights.json').read_text())
rng=random.Random(args.seed*1000+args.mix)
def sample():
    if args.mix==0:return [rng.uniform(-1,1) for _ in range(4)]
    if args.mix==1:                               # near the decision boundary
        x=[rng.uniform(-1,1) for _ in range(4)];x[0]=rng.uniform(.2,.5);return x
    return [round(rng.uniform(-1,1),2) for _ in range(4)]   # coarse inputs
c=http.client.HTTPConnection('127.0.0.1',8080,timeout=10)
ok=bad=0
for _ in range(args.n):
    x=sample();body=json.dumps(x).encode()
    c.request('POST','/predict',body,{'Content-Type':'application/json'})
    r=c.getresponse();data=r.read()
    want=int(infer(w,x)>=.5)
    if r.status==200 and json.loads(data).get('class')==want:ok+=1
    else:bad+=1
print('E5_CHECK n=%d ok=%d bad=%d'%(args.n,ok,bad))
