"""E5/E6 · the five applications, their legitimate workloads and the way a run is judged.

Everything here is a pure description: absolute command lines (the execve filename is what the kernel hook sees, so every command uses an absolute path), the
mix of requests of each validation, and the parsers that decide whether the task succeeded. The same description drives the local profiling run (strace on the
pinned images) and the runs on the bench, so the profile and the control use the same command lines."""
import json,re
FAMILY='E5-R2-20261217'
APPS=('nginx','postgres','redis','inference','compile')
RUNS=('profile','native','val1')           # profile = local strace run (seed 0, mix 0); val1 = bench, frozen policy, other seed and mix (the formal run); native = bench, no policy, only run if val1 fails (diagnosis)
SEEDS=dict(profile=0,native=1,val1=1,val2=2)
MIXES=dict(profile=0,native=1,val1=1,val2=2)
DIR='/rgr/e5'                                      # read-only hostPath with configuration and scripts (identical bytes locally and on the bench)
SECONDS=30                                         # steady load of the timed tools

IMAGE=dict(nginx='nginx',postgres='postgres',redis='redis',inference='cpu',compile='golang')   # keys of local-images.json / images.json
LOAD_IMAGE=dict(nginx='wrk')                       # applications whose load tool is not in the application image run it in a second container `load`
USER=dict(nginx='101:101',postgres='70:70',redis='999:1000',inference='65532:65532',compile='65532:65532')
PORT=dict(nginx=8080,postgres=5432,redis=6379,inference=8080,compile=None)

def start(app):
    """Command that starts the application (kubectl exec -c app). Long-lived: killed with the Pod."""
    return dict(
        nginx=['/usr/sbin/nginx','-c',DIR+'/nginx.conf','-g','daemon off;'],
        postgres=['/usr/local/bin/postgres','-D','/tmp/pgdata','-c','listen_addresses=127.0.0.1','-c','port=5432','-c','unix_socket_directories=/tmp','-c','fsync=off','-c','dynamic_shared_memory_type=mmap','-c','shared_buffers=64MB','-c','max_connections=40'],
        redis=['/usr/local/bin/redis-server','--port','6379','--bind','127.0.0.1','--save','','--appendonly','no','--dir','/tmp','--protected-mode','no'],
        inference=['/usr/local/bin/python3','-B','/work/inference.py','--bind','127.0.0.1'],
        compile=None)[app]

def prepare(app):
    """Native step run before the policy exists (kubectl exec -c app). Not part of the profile: it prepares data, it is not the application."""
    return dict(postgres=[['/usr/local/bin/initdb','-D','/tmp/pgdata','-U','bench','--auth=trust','--no-sync']]).get(app,[])

def ready(app):
    """Port the pilot polls (from the pilot VM, so the policy never sees the poll) until the application answers. None: nothing to wait for."""
    return PORT[app]

def after_start(app):
    """Commands run once the server is up and before the timed load (kubectl exec -c app). They are part of the profile."""
    return dict(postgres=[['/usr/local/bin/createdb','-h','127.0.0.1','-U','bench','bench'],
                          ['/usr/local/bin/pgbench','-h','127.0.0.1','-U','bench','-i','-s','2','--quiet','bench']]).get(app,[])

def load(app,run,seconds=SECONDS):
    """(container, argv) of the workload of `run`. The mix and the seed change from one run to the next."""
    s,m=SEEDS[run],MIXES[run]
    if app=='nginx':
        return 'load',['/usr/bin/wrk','-t2','-c16','-d%ds'%seconds,'--latency','-s',DIR+'/mix-%d.lua'%m,'http://127.0.0.1:8080/']
    if app=='postgres':
        mix=[[],['-b','select-only@8','-b','tpcb-like@2'],['-N']][m]
        return 'app',['/usr/local/bin/pgbench','-h','127.0.0.1','-U','bench','-c','8','-j','2','-T',str(seconds),'-M','simple','--random-seed=%d'%(s+1)]+mix+['bench']
    if app=='redis':
        tests=['set,get,incr','lpush,rpush,lpop,rpop,lrange_100','sadd,hset,spop,zadd,zpopmin'][m]
        return 'app',['/usr/local/bin/redis-benchmark','-h','127.0.0.1','-p','6379','-c','30','-n',str(150000*seconds//SECONDS),'-t',tests,'-d',str([64,128,256][m]),'-r','10000','--seed',str(s+1)]
    if app=='inference':
        return 'app',['/usr/local/bin/python3','-B',DIR+'/infer_client.py','--seed',str(s),'--mix',str(m),'--n',str(3000*seconds//SECONDS)]
    if app=='compile':
        pkg=['cmd/gofmt','cmd/pack','cmd/addr2line'][m]
        flags=[[],['-trimpath'],['-ldflags=-s -w']][m]
        return 'app',['/usr/bin/env','CGO_ENABLED=0','GOCACHE=/tmp/gocache','GOPATH=/tmp/gopath','HOME=/tmp','GOTOOLCHAIN=local','GOFLAGS=-p=2','/usr/local/go/bin/go','build','-buildvcs=false']+flags+['-o','/tmp/out/prog',pkg]
    raise ValueError(app)

def verify(app):
    """Command run after the load, to check its product (compile only)."""
    if app=='compile':return 'app',['/usr/local/go/bin/go','version','-m','/tmp/out/prog']
    return None

def judge(app,run,rc,out,err=''):
    """Task success of the timed load from its exit code and output. Returns (success, facts); no clock, no network."""
    text=out+'\n'+err
    f=dict(rc=rc)
    if rc!=0:return False,dict(f,why='exit status')
    if app=='nginx':
        m=re.search(r'E5_CHECK total=(\d+) bad=(\d+)',text)
        f['socket_errors']=bool(re.search(r'Socket errors',text));f['non2xx']=bool(re.search(r'Non-2xx',text))
        if not m:return False,dict(f,why='no check line')
        f['total'],f['bad']=int(m.group(1)),int(m.group(2))
        return f['total']>1000 and f['bad']==0 and not f['socket_errors'] and not f['non2xx'],f
    if app=='postgres':
        m=re.search(r'number of failed transactions: (\d+)',text);t=re.search(r'number of transactions actually processed: (\d+)',text)
        if not m or not t:return False,dict(f,why='no summary')
        f['failed'],f['processed']=int(m.group(1)),int(t.group(1))
        return f['failed']==0 and f['processed']>100 and 'ERROR' not in text,f
    if app=='redis':
        f['errors']=len(re.findall(r'(?i)\bERR\b|error',text))
        done=re.findall(r'(\d+) requests completed',text)
        f['tests']=len(done)
        return f['errors']==0 and f['tests']>=3,f
    if app=='inference':
        m=re.search(r'E5_CHECK n=(\d+) ok=(\d+) bad=(\d+)',text)
        if not m:return False,dict(f,why='no check line')
        f['n'],f['ok'],f['bad']=map(int,m.groups())
        return f['n']==f['ok']>=1000 and f['bad']==0,f
    if app=='compile':
        f['module']=bool(re.search(r'path\s+cmd/',text))
        return True,f
    raise ValueError(app)

def judge_verify(app,rc,out):
    ok=rc==0 and bool(re.search(r'path\s+cmd/\w+',out))
    return ok,dict(rc=rc,module=ok)

def archive():
    return dict(family=FAMILY,apps=APPS,runs=RUNS,seeds=SEEDS,mixes=MIXES,seconds=SECONDS,image=IMAGE,load_image=LOAD_IMAGE,user=USER,port=PORT,
                commands={a:dict(start=start(a),prepare=prepare(a),after_start=after_start(a),load={r:load(a,r) for r in RUNS},verify=verify(a)) for a in APPS})
if __name__=='__main__':print(json.dumps(archive(),indent=1))
