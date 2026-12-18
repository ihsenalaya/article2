"""E5 profiling run. The agent exports counters only, never paths, so the profile is taken with strace on the pinned images, with the command lines of
e5apps.py and the same user, mounts and ports as the Pod of the bench. Only successful execve calls are kept, plus the calls of multi-threaded programs that strace prints as `<unfinished ...>` (a superset, never a subset; the kernel hook runs only for a file that exists), with the
filename exactly as given to the call, which is what the hook hashes. Connections are the IPv4 ones (the hook mediates IPv4 only).

usage: profile_local.py APP RUN OUT.json [IMAGES.json]"""
import json,re,subprocess as sp,sys,time,secrets
from pathlib import Path
import e5apps
HERE=Path(__file__).resolve().parent
def sh(*a,check=True,timeout=300,**k):
    r=sp.run(list(a),capture_output=True,text=True,timeout=timeout,**k)
    if check and r.returncode:raise RuntimeError(' '.join(a[:4])+': '+(r.stderr or r.stdout)[-400:])
    return r
def image_ref(key,table):return table[key]['image']
def parse(text):
    execs,conns,devs=set(),set(),set()
    for line in text.splitlines():
        m=re.search(r'\bexecve(?:at)?\((?:[A-Z_0-9]+, )?"([^"]*)".*(?:\) = 0|<unfinished \.\.\.>)$',line)
        if m:execs.add(m.group(1));continue
        m=re.search(r'\bopen(?:at2?)?\((?:[A-Z_0-9]+, )?"(/dev/[^"]*)".*(?:\) = \d+|<unfinished \.\.\.>)$',line)
        if m:devs.add(m.group(1));continue
        m=re.search(r'connect\(\d+, \{sa_family=AF_INET, sin_port=htons\((\d+)\), sin_addr=inet_addr\("([0-9.]+)"\)\}, \d+\) = (0|-1 EINPROGRESS)',line)
        if m:conns.add((m.group(2),int(m.group(1))))
    return execs,conns,devs
def run(app,run_name,out,table):
    token=secrets.token_hex(4);names=[]
    def start(image,name,user='0:0',net=None,extra=()):
        cmd=['docker','run','-d','--name',name,'--entrypoint','/bin/sh','--user',user,'--cap-add','SYS_PTRACE','-v',str(HERE/'e5files')+':/rgr/e5:ro']
        if net:cmd+=['--network','container:'+net]
        cmd+=[*extra,image,'-c','apk add --no-cache strace >/dev/null 2>&1; echo ready; exec sleep 3600']
        sh(*cmd);names.append(name)
        for _ in range(120):
            if 'ready' in sh('docker','logs',name,check=False).stdout:return
            time.sleep(1)
        raise RuntimeError('strace not installed in '+name)
    traces=[]
    def traced(name,user,argv,detach=False,tag=''):
        n=len(traces);path='/tmp/prof-%d.txt'%n;traces.append((name,path))
        cmd=['docker','exec']+(['-d'] if detach else [])+['--user',user,name,'/usr/bin/strace','-f','-qq','--seccomp-bpf','-s','300','-e','trace=execve,execveat,connect,open,openat,openat2','-o',path]+argv
        return sh(*cmd,check=False,timeout=600)
    app_name='rgp-%s-%s'%(app,token);user=e5apps.USER[app]
    start(image_ref(e5apps.IMAGE[app],table),app_name)
    load_name=None
    try:
        if app in e5apps.LOAD_IMAGE:
            load_name='rgl-%s-%s'%(app,token);start(image_ref(e5apps.LOAD_IMAGE[app],table),load_name,net=app_name)
        sh('docker','exec','--user','0:0',app_name,'sh','-c','mkdir -p /tmp && chmod 1777 /tmp')
        for cmd in e5apps.prepare(app):sh('docker','exec','--user',user,app_name,*cmd)
        srv=e5apps.start(app)
        if srv:
            traced(app_name,user,srv,detach=True)
            port=e5apps.ready(app)
            for _ in range(60):
                r=sh('docker','exec',app_name,'sh','-c','cat /proc/net/tcp | grep -qi ":%04X " && echo up'%port,check=False)
                if 'up' in r.stdout:break
                time.sleep(1)
            else:raise RuntimeError('server did not open its port')
        for cmd in e5apps.after_start(app):
            r=traced(app_name,user,cmd)
            if r.returncode:raise RuntimeError('after_start failed: '+r.stderr[-300:]+r.stdout[-300:])
        where,argv=e5apps.load(app,run_name)
        cname=load_name if where=='load' else app_name
        started=time.time()
        r=traced(cname,('65532:65532' if where=='load' else user),argv)
        facts=dict(rc=r.returncode,seconds=round(time.time()-started,1))
        ok,j=e5apps.judge(app,run_name,r.returncode,r.stdout,r.stderr)
        v=e5apps.verify(app)
        if v:
            rv=traced(app_name,user,v[1]);vok,vj=e5apps.judge_verify(app,rv.returncode,rv.stdout);ok=ok and vok;j['verify']=vj
        time.sleep(1)
        execs,conns,devs=set(),set(),set()
        for name,path in traces:
            text=sh('docker','exec',name,'cat',path,check=False).stdout
            e,c,dv=parse(text);execs|=e;conns|=c;devs|=dv
        res=dict(app=app,run=run_name,success=ok,judge=j,load_tail=(r.stdout+r.stderr)[-600:],exec=sorted(execs),connect=sorted([list(c) for c in conns]),dev=sorted(devs))
        Path(out).write_text(json.dumps(res,indent=1,sort_keys=True)+'\n')
        return res
    finally:
        for n in names:sh('docker','rm','-f',n,check=False)
if __name__=='__main__':
    app,run_name,out=sys.argv[1:4]
    table=json.loads(Path(sys.argv[4] if len(sys.argv)>4 else HERE/'local-images.json').read_text())
    r=run(app,run_name,out,table)
    print(app,run_name,'success' if r['success'] else 'FAILED',json.dumps(r['judge']),len(r['exec']),'execs',r['connect'],'dev',r['dev'])
