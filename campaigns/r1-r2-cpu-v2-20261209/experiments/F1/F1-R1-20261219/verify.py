"""F1 acquisition replay with no infrastructure dependency."""
import base64,csv,hashlib,io,json,re,struct,tarfile,tempfile,collections
from pathlib import Path
import plan
HERE=Path(__file__).resolve().parent
PROGRAMS=['execve','open','openat','connect']
FIELDS=['self_user_us','self_sys_us','children_user_us','children_sys_us']
TAGS=['generator-bin','observer-bin','observer/agent.o','observer/diagnostic.o']

def need(ok,why):
    if not ok: raise ValueError(why)
def get(p):
    def unique(items):
        need(len(dict(items))==len(items),'duplicate key')
        return dict(items)
    return json.loads(p.read_bytes(),object_pairs_hook=unique)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def builds():
    pins=get(HERE/'build.json')
    for f,h in pins['sources'].items():
        need(digest(HERE/f)==h,'build source mismatch '+f)
    need((HERE/'roster.csv').read_bytes()==plan.encode(),'order')
    return pins
def selection(phase,block):
    if phase=='primary':
        need(block in range(1,31),'block range')
        return plan.order(block)
    need(block==0 and phase in ('pilot','profile','diagnostic'),'nonprimary')
    return [dict(variant=v,mode=m) for v in plan.VARIANTS for m in plan.MODES]
def read_tar(p,folder,expected=None):
    seen={}
    with tarfile.open(p,'r:gz') as raw:
        for m in raw:
            name=m.name.removeprefix('./')
            if m.isdir() and name in ('.','clocks'):continue
            need(m.isfile() and re.fullmatch(r'(?:clocks/)?[a-zA-Z0-9._-]+',name)
                 and name not in seen and '..' not in name and m.size<50000000,'archive member')
            data=raw.extractfile(m).read()
            fn=folder/name
            fn.parent.mkdir(exist_ok=True)
            with fn.open('xb') as f:f.write(data)
            seen[name]=sha(data)
    if expected is not None:need(seen==expected,'archive inventory')
    return seen
def counter(s):
    need(len(s)==4 and all(len(r)==8 and all(type(x)==int and x>=0 for x in r) for r in s),'per CPU readings')
    return list(map(sum,s))
def diff(a,b):
    counter(a);counter(b)
    need(all(y>=x for v,w in zip(a,b) for x,y in zip(v,w)),'nonmonotone counter')
    return [y-x for x,y in zip(counter(a),counter(b))]
def workload(g,cmd):
    need(g['variant']==cmd['cell']['variant'] and g['target']=='/bin/true' and g['clock']=='CLOCK_MONOTONIC'
         and g['concurrency']==1 and g['n']==g['attempted']==len(g['child_pids'])==2000,'command')
    need(g['go_version']==get(HERE/'build.json')['go'] and g['pid']==cmd['generator_pid'] and
         g['cgroup_path']==cmd['cgroup_path'] and g['cgroup_id']==cmd['cgroup_id'] and
         cmd['argv']==['/var/tmp/rg-f1/bin/generator','--variant='+g['variant'],'--n=2000'],'generator binding')
    need(cmd['before']['stamp']['end_ns']<=cmd['begin_ns']<=g['start_ns']<g['end_ns']<=cmd['end_ns']
         <=cmd['after']['stamp']['mono_ns'] and g['wall_ns']==g['end_ns']-g['start_ns'],'monotone timing')
    need(g['errors']+g['completed']==2000 and min(g['errors'],g['completed'])>=0 and
         (cmd['exit'],g.get('failure'))==((1,'child_execution') if g['errors'] else (0,None)),'completion accounting')
    pids=[p for p in g['child_pids'] if p]
    need(len(set(pids))==len(pids)>=g['completed'] and all(i>1 for i in pids),'child PID evidence')
    for k in FIELDS:
        need(type(g[k])==int and g[k]==g['after'][k]-g['before'][k]>=0,'CPU accounting '+k)
    return {k:g[k] for k in ['attempted','completed','errors','wall_ns',*FIELDS]}
def parse_events(raw,g,cmd):
    need(len(raw)==296*cmd['event_count'] and sha(raw)==cmd['event_sha256'],'event bytes')
    counts=collections.Counter()
    paths=collections.Counter()
    exec_pids=[]
    for offset in range(0,len(raw),296):
        cid,t,pid,tgid,kind,decision,hook=struct.unpack_from('<QQIIBBB',raw,offset)
        need(cid==g['cgroup_id'] and cmd['begin_ns']<=t<=cmd['end_ns'] and
             kind in (1,2,3,4) and decision==2 and hook==0,'audit event identity')
        if g['start_ns']<=t<g['end_ns']:
            name=['','exec','file','connect','device'][kind]
            path=raw[offset+36:offset+292].split(b'\0')[0].decode('utf8','replace')
            counts[name]+=1
            paths[(name,path)]+=1
            if kind==1:
                exec_pids.append(tgid)
                need(path=='/bin/true' and pid==tgid,'execution event')
    need(len(set(exec_pids))==len(exec_pids) and set(exec_pids)<=set(g['child_pids']),'child attribution')
    return counts,[dict(kind=k,path=p,count=v) for (k,p),v in sorted(paths.items())]
def inspect(folder,req,env):
    import timing
    pins=builds()
    code=req['id']
    phase=req['phase']
    b=req['block']
    need(req['cells']==selection(phase,b) and get(folder/'plan.json')==req,'request')
    need(get(folder/'baseline.json')==env['baseline']==get(folder/'restored.json')
         and get(folder/'exit.json')['rc']==0,'baseline or observer exit')
    need(re.fullmatch(phase[0]+f'{b:02d}-[0-9a-f]{{12}}',code),'job id')
    profile=phase in ('profile','diagnostic')
    start=get(folder/'attached.json')
    finish=get(folder/'end.json')
    stop=get(folder/'detached.json')
    need(start['id']==code and start['phase']==phase and start['event_size']==296 and
         start['program_stats_requested']==profile and start['boot']==env['worker_boot']
         and start['kernel']==env['kernel'] and start['target_sha256']==env['target_sha256'],'worker identity')
    for label,key in zip(['generator','observer','audit','diagnostic'],TAGS):
        need(start[label+'_sha256']==pins['sha256'][key],'build hash '+key)
    audit=start['audit']
    ps=audit['programs']
    maps=audit['maps']
    need(audit==finish['audit'] and set(ps)=={'trace_'+k for k in PROGRAMS} and
         len({r['id'] for r in ps.values()})==4 and all(r['tag'] for r in ps.values()),'attached programs')
    need(maps['events']['max']==1048576 and maps['event_counters']['max']==4,'map size')
    for name in PROGRAMS:
        rule='exec_rules' if name=='execve' else 'net_rules' if name=='connect' else 'file_rules'
        config='f1_exec_config' if name=='execve' else 'cgroup_configs'
        need(set(ps['trace_'+name]['map_ids'])=={maps[k]['id'] for k in [rule,config,'event_counters','events']},'program maps')
    need(profile==('diagnostic' in start),'profile isolation')
    if profile:need(set(start['diagnostic']['programs'])=={'total_'+k for k in PROGRAMS},'diagnostic programs')
    last=start['stamp']['end_ns']
    rawcounts=None
    windows=[];rows=[];mon=[];stats=[];paths=[]
    for pos,cell in enumerate(req['cells'],1):
        prefix=f'{pos:02d}-'
        cmd=get(folder/(prefix+'measurement.json'))
        g=get(folder/(prefix+'stdout.json'))
        need(cmd['stdout_sha256']==digest(folder/(prefix+'stdout.json')) and
             (folder/(prefix+'stderr.txt')).is_file() and cmd['position']==pos and cmd['cell']==cell
             and cmd['id']==code and cmd['uid']==65534 and cmd['cgroup_path']==f'/rg-f1-{code}-{pos:02d}'
             and cmd['cgroup_removed'],'measurement identity')
        tag=dict(block=b,position=pos,attempt=code+f'-{pos:02d}',**cell)
        rows.append(dict(**tag,**workload(g,cmd)))
        windows.append((g['start_ns'],g['end_ns']))
        n=int(cell['mode'][1])
        first=cmd['before'];final=cmd['after'];clean=cmd['cleaned']
        need(first['stamp']['mono_ns']>=last and clean['stamp']['mono_ns']>=final['stamp']['end_ns'],'order')
        last=clean['stamp']['end_ns']
        for k,min_n in [('f1_exec_config',1),('cgroup_configs',2)]:
            want=[0]*5+[n,0,0] if n>=min_n else None
            need(first[k]==final[k]==want and clean[k] is None,'configuration '+k)
        if rawcounts is None:need(counter(first['counters'])==[0]*4,'nonzero initial counters')
        else:need(rawcounts==first['counters'],'out of band counters')
        generated,emitted,dropped,lsm=diff(first['counters'],final['counters'])
        need(generated==emitted+dropped and lsm==0 and emitted==cmd['event_count'] and
             (generated==0 if n!=3 else generated>0) and clean['counters']==final['counters'],'ring accounting')
        rawcounts=clean['counters']
        f=folder/(prefix+'events.bin')
        count,found=parse_events(f.read_bytes() if f.exists() else b'',g,cmd)
        paths.extend(dict(**tag,**y) for y in found)
        item=dict(**tag,cgroup=g['cgroup_id'],pid=g['pid'],start_ns=g['start_ns'],end_ns=g['end_ns'],
                  generated=generated,emitted=emitted,dropped=dropped,inside=sum(count.values()),
                  executions=count['exec'],files=count['file'],devices=count['device'],connections=count['connect'])
        if n==3 and not g['errors'] and not dropped:need(count['exec']==2000,'missing execution evidence')
        mon.append(item)
        if profile:
            calls=diff(first['calls'],final['calls'])
            need(calls[0]>=g['completed']+1 and calls[1]+calls[2]>0,'diagnostic attribution')
            if n==3:need(sum(calls)==generated,'diagnostic and audit counts')
        for i,k in enumerate(PROGRAMS):
            p='trace_'+k
            a,z=first['programs'][p],final['programs'][p]
            delta={q:z[q]-a[q] for q in ['run_time_ns','run_cnt','recursion_misses']}
            need(min(delta.values())>=0,'stats regressed')
            if profile:
                need(delta['run_cnt']>=calls[i] and (delta['run_time_ns']>0 or not delta['run_cnt']),'profiling')
                stats.append(dict(**tag,program=p,program_id=ps[p]['id'],workload_calls=calls[i],**delta))
            else:need(not a['run_cnt'] and not z['run_cnt'] and not z['run_time_ns'],'kernel statistics active')
    need(last<=finish['stamp']['mono_ns']<=stop['mono_ns'] and rawcounts==finish['counters'],'end boundary')
    need(stop['end_ns']<=get(folder/'exit.json')['mono_ns'],'close boundary')
    need(len({x['cgroup'] for x in mon})==8,'reused group')
    clocks=timing.assess(folder,windows,env['worker_boot'],env['pilot_boot'])
    return dict(rows=rows,controls=mon,kernel=stats,paths=paths,clocks=clocks)

def replay(attempt):
    req=get(attempt/'plan.json')
    need(req['id']==attempt.name,'folder')
    env=get(attempt.parent.parent/'preflight.json')
    manifest=get(attempt/'manifest.json')
    need(digest(attempt/'raw.tar.gz')==manifest['sha256'],'archive digest')
    with tempfile.TemporaryDirectory() as work:
        folder=Path(work)
        read_tar(attempt/'raw.tar.gz',folder,manifest['members'])
        need(get(folder/'plan.json')==req,'plan identity')
        if (attempt/'result.json').is_file() and get(attempt/'result.json')['status']=='excluded':return None
        return inspect(folder,req,env)
