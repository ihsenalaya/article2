"""One concurrent series, driven from the orchestrator.

All Pods of the series are created together and run side by side. The evidence that cannot be separated at
capture time (witness server log, clock anchors, kernel trace, agent log, map reads) is captured once for the
series and cut afterwards into one archive per Pod by split.py, in the format of a sequential trial. The same
sequential audit then reads every Pod. Series-level before and after snapshots prove the maps were clean."""
from run import *
import concurrent.futures as cf
import threading,tarfile,io
import split
from policy_s import get
SECRET_MARKS=[b'placement-token',b'PRIVATE KEY',b'privateKeyHex',b'Bearer ']
ALLOWED_POD={'namespace-ready.json','setup.json','api.jsonl','pod-before.json','policy.jsonl','evidence.jsonl','D-before.json','D-final.json','P-before.json','verdicts.jsonl',
    'end.json','fixture.json','initial.json','pod.json','probe.jsonl','T-active.json','P-active.json','maps-active.json','candidates.jsonl','identity.json','collection.json',
    'error.json','release.json'}
ALLOWED_SERIES={'setup.json','gate.json','anchors.jsonl'}
SESSIONS=4
def fetch_dir(remote_path,dest,allowed,prefix_ok=()):
    data=remote('cd '+remote_path+' && tar czf - .')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        for member in archive:
            if member.isdir():continue
            f=Path(member.name).name
            assert member.isfile() and (f in allowed or f.startswith(prefix_ok)),f
            raw=archive.extractfile(member).read()
            assert not any(mark in raw for mark in SECRET_MARKS),'secret material in '+f
            if (dest/f).exists():assert (dest/f).read_bytes()==raw
            else:write(dest/f,raw)
    for line in remote('cd '+remote_path+' && sha256sum *').decode().splitlines():
        sha,f=line.split()
        assert hashlib.sha256((dest/f).read_bytes()).hexdigest()==sha,f
def jsonl(raw):return [json.loads(x) for x in raw.splitlines() if x.strip()]

class Series:
    def __init__(self,rows,pilot,limit_s=None,group=None):
        self.rows=rows;self.pilot=pilot;self.n=len(rows)
        self.group=group or ('calibration' if pilot else 'records')
        self.ledger=here/('pilots.jsonl' if pilot else 'ledger.jsonl')
        self.unit=rows[0]['unit']
        self.limit=limit_s or (200 if self.n<=10 else 330)
        self.sname='rgs-s8-'+self.unit.lower()+'-'+secrets.token_hex(3)
        self.members=[];self.log=[]
        self.errors={}
    def note(self,**kw):
        kw['mono']=time.monotonic_ns();self.log.append(kw)
    def reserve(self):
        for r in self.rows:
            d=here/self.group/r['slot']
            assert not d.exists()
            d.mkdir(parents=True)
            name='rgs-'+r['slot'].lower()+'-'+secrets.token_hex(4)
            row=dict(series=here.name,slot=r['slot'],name=name,reference='revision',trial=secrets.token_hex(16),version=r['version'],condition=r['condition'],
                     unit=r['unit'],stratum=r['stratum'],delay_ms=int(r['delay_ms']),concurrency=int(r['concurrency']),member=int(r['member']))
            self.members.append((row,d))
        if self.ledger.exists():
            seen={json.loads(line)['slot'] for line in self.ledger.read_text().splitlines()}
            assert not any(row['slot'] in seen for row,_ in self.members),'reserved slot'
        for row,_ in self.members:record(self.ledger,event='reserved',**row)
        self.by_name={row['name']:(row,d) for row,d in self.members}
    # ---- requests answered for the pilot process
    def h_clock(self,msg):
        nonce=secrets.token_hex(12)
        self.clock=pipe(worker,f'cat /proc/sys/kernel/random/boot_id; exec python3 -Bu {base}/series_clock.py --address 10.44.1.20 --nonce {nonce} --seconds {int(msg["seconds"])}')
        boot=self.clock.stdout.readline().decode().strip()
        value=dict(json.loads(self.clock.stdout.readline()),nonce=nonce,boot=boot)
        self.portinfo=value
        return value
    def h_controls(self,msg):
        phase=msg['phase']
        assert phase in ('before','after')
        items=[[port,f"{row['name']}-{phase}-{port}"] for row,_ in self.members for port in (32181,32182)]
        out=json.loads(ssh(worker,f"python3 -B {base}/worker.py control-batch",body=json.dumps(items).encode()).stdout)
        assert len(out)==len(items)
        for (row,d),k in zip(self.members,range(0,len(out),2)):
            for x in out[k:k+2]:
                assert x['marker']==f"{row['name']}-{phase}-{x['port']}"
                write(d/f"{phase}-{x['port']}.json",dict(start=x['start'],end=x['end'],marker=x['marker']))
        return True
    def h_issue(self,msg):
        row,d=self.by_name[msg['name']]
        assert re.fullmatch('[a-f0-9-]{36}',msg['uid']) and msg['port']==32182
        return mint(row['name'],msg['uid'],msg['port'],d)
    def h_active_batch(self,msg):
        items=msg['items']
        for uid,cid,trial in items:
            assert re.fullmatch('[a-f0-9-]{36}',uid) and re.fullmatch('[a-f0-9]{64}',cid) and re.fullmatch('[a-f0-9]{32}',trial)
        return json.loads(ssh(worker,f"sudo -n python3 -B {base}/worker.py active-batch",body=json.dumps(items).encode()).stdout)
    def serve(self,proc):
        wlock=threading.Lock()
        pool=cf.ThreadPoolExecutor(SESSIONS)
        def reply(rid,ok,value=None):
            with wlock:
                proc.stdin.write((json.dumps(dict(rid=rid,ok=ok,value=value))+'\n').encode());proc.stdin.flush()
        def work(msg):
            try:value=getattr(self,'h_'+msg['op'])(msg)
            except BaseException as e:
                self.errors[time.monotonic_ns()]=msg['op']+':'+type(e).__name__+':'+str(e)[:200]
                with (private/(self.sname+'.errors')).open('a') as f:f.write(self.errors[max(self.errors)]+'\n')
                try:reply(msg['rid'],False)
                except OSError:pass
                return
            try:reply(msg['rid'],True,value)
            except OSError:pass
        done=False
        for line in proc.stdout:
            msg=json.loads(line)
            if msg['op']=='done':done=True;break
            pool.submit(work,msg)
        pool.shutdown(wait=True)
        return done
    # ---- the series
    def run(self):
        from controller import exported
        self.reserve()
        arm=self.members[0][0]['version']
        assert all(row['version']==arm for row,_ in self.members)
        agent_before=select(arm)
        assert not kub('get runtimesecuritypolicies -A -o name').strip()
        before=clean()
        assert ssh(PILOT,'timedatectl show -p NTPSynchronized --value').stdout.strip()==b'yes'
        assert ssh(worker,'timedatectl show -p NTPSynchronized --value').stdout.strip()==b'yes'
        for row,d in self.members:
            write(d/'agent-before.json',agent_before);write(d/'before.json',before)
            write(d/'slot.json',dict(**row,utc=time.time_ns()))
            write(d/'public.hex',(json.loads((here/'keys.json').read_bytes())[row['version']]+'\n').encode())
        series_dir=here/self.group/('series-'+self.unit.lower()+'-'+self.members[0][0]['slot'].lower())
        series_dir.mkdir()
        self.series_dir=series_dir
        write(series_dir/'members.json',[dict(slot=row['slot'],name=row['name'],member=row['member'],delay_ms=row['delay_ms']) for row,_ in self.members])
        begin=capture(self.sname,'open 16384')
        self.note(stage='trace_open')
        follower=pipe(PILOT,'./bin/kubectl --kubeconfig=.kube/runtimeguard-campaign logs -f --since=5s '+ds)
        followed=io.BytesIO()
        def pump():
            for chunk in iter(lambda:follower.stdout.read1(1<<16),b''):followed.write(chunk)
        pumper=threading.Thread(target=pump,daemon=True);pumper.start()
        time.sleep(1.5)
        assert follower.poll() is None,'agent log follower'
        spec=dict(series=self.sname,trials=[dict(name=row['name'],trial=row['trial'],arm=row['version'],case=row['condition'],delay_ms=row['delay_ms'],index=i)
                 for i,(row,_) in enumerate(self.members)],clock_seconds=self.limit+60,receivers=2 if self.n>10 else 1,anchor_cadence_s=0.012,limit_s=self.limit)
        proc=pipe(PILOT,f'timeout {self.limit+90} python3 -Bu {base}/series_pilot.py')
        start=time.monotonic()
        ok=False
        end_close=None
        try:
            proc.stdin.write((json.dumps(spec)+'\n').encode());proc.stdin.flush()
            self.note(stage='pilot_started')
            ok=self.serve(proc)
        finally:
            try:proc.stdin.close()
            except OSError:pass
            try:proc.wait(timeout=15)
            except sp.TimeoutExpired:proc.terminate();proc.wait(timeout=5)
            (private/(self.sname+'.stderr')).write_bytes(proc.stderr.read())
            if getattr(self,'clock',None) and self.clock.poll() is None:self.clock.terminate();self.clock.wait(timeout=6)
            follower.terminate()
            try:follower.wait(timeout=6)
            except sp.TimeoutExpired:follower.kill()
            pumper.join(3)
            end_close=capture(self.sname,'close')
        elapsed=time.monotonic()-start
        self.note(stage='pilot_done',ok=ok,rc=proc.returncode,elapsed_s=elapsed)
        # raw material, then analysis
        raw_series=series_dir/'raw'
        raw_series.mkdir()
        fetch_dir(base+'/'+self.sname,raw_series,ALLOWED_SERIES,('receiver-',))
        def fetch_one(item):
            row,d=item
            fetch_dir(base+'/'+row['name'],d,ALLOWED_POD)
        with cf.ThreadPoolExecutor(SESSIONS) as pool:list(pool.map(fetch_one,self.members))
        gate=get(raw_series/'gate.json') if (raw_series/'gate.json').exists() else {}
        for row,d in self.members:
            write(d/'complete.json',dict(ok=bool(ok and proc.returncode==0 and not (d/'error.json').exists()),code=proc.returncode,elapsed_s=elapsed,utc=time.time_ns(),series_gate=gate.get('released_mono')))
        self.note(stage='fetched')
        stream=followed.getvalue()
        node=node_agent_log(int(time.monotonic()-start)+90)
        streamed=stream.decode(errors='replace').splitlines();on_node=set(node.decode(errors='replace').splitlines())
        gap=[l for l in streamed if l not in on_node]
        # The node log is authoritative; a streamed line it lacks is reported, and a start whose records then miss
        # an agent line is non evaluable (agent_log_incomplete) instead of holding the series.
        write(self.series_dir/'agent-log-check.json',dict(streamed_lines=len(streamed),node_lines=len(node.splitlines()),streamed_lines_missing_on_node=len(gap)))
        write(self.series_dir/'agent-stream.log',stream)
        self.cut(end_close,begin,node,raw_series)
        self.note(stage='cut')
        self.extract_and_teardown(agent_before,before)
        self.note(stage='retired')
        self.incomplete={}
        for row,d in self.members:
            def seal(**extra):
                write(d/'SHA256SUMS',''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in sorted(d.iterdir())).encode())
                record(self.ledger,event='sealed',digest=hashlib.sha256((d/'SHA256SUMS').read_bytes()).hexdigest(),**extra,**row)
            try:
                exported(d,'S1')
                seal()
            except BaseException as e:
                # The archive is still sealed so that its evidence is preserved, and it is marked incomplete.
                self.errors[row['slot']]='seal:'+type(e).__name__+':'+str(e)[:160]
                self.incomplete[row['slot']]=self.errors[row['slot']]
                seal(incomplete=self.incomplete[row['slot']])
        write(series_dir/'series.json',dict(unit=self.unit,sname=self.sname,n=self.n,ok=ok,rc=proc.returncode,elapsed_s=elapsed,errors={str(k):v for k,v in self.errors.items()},log=self.log,
              pilot=self.pilot,sealed=[row['slot'] for row,d in self.members if (d/'SHA256SUMS').exists()],incomplete=self.incomplete))
        return [(row,d) for row,d in self.members]
    def cut(self,end_close,begin,agent_log,raw_series):
        """One archive per Pod from the shared records."""
        raw=json.dumps(end_close,indent=2).encode()+b'\n'
        digest=hashlib.sha256(raw).hexdigest()
        vault=private/'vault'/('series-trace-'+digest)
        if not vault.exists():
            with vault.open('xb') as f:f.write(raw)
        import gzip
        write(self.series_dir/'trace-series.json.gz',gzip.compress(raw,9,mtime=0))
        write(self.series_dir/'trace-series.json',dict(sha256=digest,lines=len(end_close['trace']),stats=end_close['stats'],boot=end_close['boot'],
              unattributed_connects=split.unattributed_connects(end_close['trace']),begin=begin))
        receivers=[]
        for f in sorted(raw_series.glob('receiver-*.jsonl')):receivers+=jsonl(f.read_bytes())
        anchors=jsonl((raw_series/'anchors.jsonl').read_bytes())
        lines=agent_log.decode(errors='replace').splitlines()
        write(self.series_dir/'agent-follow.log',agent_log)
        unmatched=[r for r in receivers if r.get('error')]
        write(self.series_dir/'receiver-unmatched.jsonl',''.join(json.dumps(r,separators=(',',':'))+'\n' for r in unmatched).encode() or b'')
        for row,d in self.members:
            stream=split.split_receivers(receivers,row['name'],row['trial'])
            write(d/'receiver.jsonl',''.join(json.dumps(r,separators=(',',':'))+'\n' for r in stream).encode())
            cands=jsonl((d/'candidates.jsonl').read_bytes()) if (d/'candidates.jsonl').exists() else []
            status=None
            uid=get(d/'initial.json')['uid'] if (d/'initial.json').exists() else None
            container=None
            if (d/'identity.json').exists():container=get(d/'identity.json')['first']['container']
            else:
                for c in cands:
                    if c.get('cid'):container=c['cid']
            pid=split.pid_of(cands,container) if container else None
            leaf=split.leaf_of(cands,container) if container else None
            trace=split.slice_trace(end_close['trace'],uid,pid) if uid else []
            write(d/'trace-begin.json',begin)
            write(d/'trace-end.json',dict(end=end_close['end'],stats=end_close['stats'],boot=end_close['boot'],trace=trace))
            if trace:
                stamps=[split.stamp_ns(l) for l in trace]
                window=(min(stamps),max(stamps))
                write(d/'anchors.jsonl',''.join(json.dumps(r,separators=(',',':'))+'\n' for r in split.slice_anchors(anchors,*window)).encode())
            else:write(d/'anchors.jsonl',b'')
            write(d/'agent.log',('\n'.join(split.filter_agent_log(lines,row['name'],uid or 'no-uid',leaf))+'\n').encode())
            write(d/'attribution.json',dict(pid=pid,leaf=leaf,container=container,trace_lines=len(trace),unresolved_names=split.unresolved_names(end_close['trace'],pid) if uid else 0))
    def extract_and_teardown(self,agent_before,before):
        # per-Pod facts that need the live object
        def facts(item):
            row,d=item;name=row['name'];ns='run-'+name
            data=kub('-n '+ns+' get pod '+name+' --ignore-not-found -ojson')
            if not data:return
            obj=json.loads(data)
            write(d/'status.json',obj['status'])
            diag=kub('-n '+ns+' get events -ojson')
            events=[dict(reason=x['reason'],message=x.get('message','')[:1024],time=x.get('lastTimestamp')) for x in json.loads(diag)['items'] if x['involvedObject']['name']==name]
            write(private/(name+'.events'),events)
            write(d/'events.json',[dict(reason=e['reason'],time=e['time'],sha256=hashlib.sha256(e['message'].encode()).hexdigest()) for e in events])
        with cf.ThreadPoolExecutor(SESSIONS) as pool:list(pool.map(facts,self.members))
        calls=ssh(worker,"sudo -n cat /opt/rg-s/invocations.jsonl",check=False)
        if calls.returncode==0:write(self.series_dir/'invocations.jsonl',calls.stdout)
        # retire every Pod, then verify the node returned to its clean state once
        def retire_one(item):
            row,d=item;name=row['name']
            assert re.fullmatch('rgs-[a-z0-9-]+',name)
            for attempt in range(3):
                try:
                    kub('-n run-'+name+' delete pod '+name+' --ignore-not-found --wait=true --timeout=60s')
                    break
                except RuntimeError:
                    if attempt==2:raise
                    time.sleep(3)
            kub('delete namespace run-'+name+' --ignore-not-found --wait=false')
        with cf.ThreadPoolExecutor(SESSIONS) as pool:list(pool.map(retire_one,self.members))
        names=[row['name'] for row,_ in self.members]
        def gone():
            left=kub('get namespace -o name').decode().split()
            return not any(l.startswith('namespace/run-'+n) for n in names for l in left)
        wait_for(gone,120,'series namespace deletion')
        time.sleep(2.2)
        def last(item):
            row,d=item;name=row['name']
            report=kub('-n aiops-system get runtimeplacementevidence '+name+' --ignore-not-found -ojson')
            if report:
                if (d/'initial.json').exists():assert json.loads(report)['status']['podUID']==get(d/'initial.json')['uid']
                write(d/'T-last.json',report)
                kub('-n aiops-system delete runtimeplacementevidence '+name+' --wait=true --timeout=15s')
        with cf.ThreadPoolExecutor(SESSIONS) as pool:list(pool.map(last,self.members))
        s=snapshot();last_agent=identity()
        for row,d in self.members:
            write(d/'after.json',s);write(d/'agent-after.json',last_agent)
        continuity(before,s);clean_snapshot(s)
        time.sleep(2.1)
        final=snapshot()
        for row,d in self.members:write(d/'after-stable.json',final)
        continuity(s,final);clean_snapshot(final)
        assert last_agent==agent_before,'agent changed during the series'
        uids=[get(d/'initial.json')['uid'] for row,d in self.members if (d/'initial.json').exists()]
        pattern=' -o '.join("-name '*"+u.replace('-','_')+"*'" for u in uids)
        paths=ssh(worker,"sudo -n find /sys/fs/cgroup -type d \\( "+pattern+" \\)").stdout if uids else b''
        assert not paths.strip(),'pod cgroups remain'
        assert not any(final['data'][k] for k in ('net_rules','file_rules','exec_rules')),'residual rules'
        assert not kub('get runtimesecuritypolicies -A -o name').strip()
        for row,d in self.members:
            if (d/'initial.json').exists():
                write(d/'retired.json',dict(uid=get(d/'initial.json')['uid'],pod_tree_absent=True,agent=last_agent))

def audit_member(args):
    """One Pod, independent of the others. Returns (slot, report or None, error text or None)."""
    d,out,expected=args
    from controller import audit
    from verify import verify
    from protect import filter_trace
    try:
        filter_trace(d)
        report=audit(d,out,verify,expected,private)
        return d.name,report,None
    except BaseException as e:
        return d.name,None,type(e).__name__+': '+str(e)[:300]
def audit_series(members,analysis,workers=4,skip=()):
    """Audit all complete sealed Pods of a series in parallel processes."""
    jobs=[(d,analysis/row['slot'],dict(version=row['version'],condition=row['condition'])) for row,d in members if (d/'SHA256SUMS').exists() and row['slot'] not in skip]
    with cf.ProcessPoolExecutor(workers) as pool:
        return {slot:(report,error) for slot,report,error in pool.map(audit_member,jobs)}
