from assignment_control import *
sys.path.insert(0,str(rel))
import controller_transport as channel
sys.path.insert(0,str(s))

def progress():
 (d/'progress').write_text(str(mono()))
def identify():
 w=d/'identity';w.mkdir()
 expected=sh('nvidia-smi --query-gpu=uuid --format=csv,noheader').decode().strip()
 require(re.fullmatch('GPU-[a-fA-F0-9-]{36}',expected),'one GPU')
 saveb(w/'uuid',expected)
 claim=device(w,secrets.token_hex(32),expected,True)
 note('attested-local',gpu=sha(expected.encode())[:10])
def kub(cmd,*args,**kw):
 return sh('k3s kubectl --request-timeout=8s '+cmd,*args,**kw)
def observation(record):
 return json.loads(sh('python3 -IB '+host+'/guest_device.py observe',wire(record)))
def stage(w,arm):
 node,=json.loads(kub('get nodes -o json'))['items']
 node=node['metadata']['name']
 obj,folder=pod(arm,node)
 saveb(w/'manifest',obj)
 name=obj['metadata']['name']
 sh(f'mkdir -m700 {folder};systemd-run --quiet --collect --unit={name} --property=RuntimeMaxSec=240 /usr/bin/python3 -IB {host}/guest_device.py {folder}; for i in {{1..50}}; do if test -S {folder}/device.sock;then exit 0;fi;sleep .1;done;exit 1')
 created=json.loads(kub('create -f - -o json',wire(obj)))
 saveb(w/'created',created)
 uid=created['metadata']['uid']
 record=dict(pod=name,node=node,uid=uid)
 saveb(w/'pod-record',record)
 note('pod',pod=name)
 for _ in range(34):
  live=json.loads(kub('-n rg-h0 get pod '+name+' -o json'))
  saveb(w/'running',live)
  phase=live['status']['phase']
  require(live['metadata']['uid']==uid and phase not in ('Failed','Succeeded'),'container failed')
  if phase=='Running' and sh(f'test ! -f {folder}/pid || cat {folder}/pid'):break
  time.sleep(1)
 else:raise ValueError('pending')
 o=observation(record)
 saveb(w/'observation',o)
 if (d/'prior-leaves').exists():require(int(o['Cgroup']) not in local(d/'prior-leaves'),'retired leaf collision')
 require(o['RestartCount']==0 and o['GPU']==local(d/'identity/uuid') and o['UID']==uid and o['Node']==node
         and o['ContainerDeviceObserved'] and o['Image']==audit.IMAGE and o['RuntimeClass']=='nvidia'
         and o['PID']==int(sh('cat '+folder+'/pid')),'invalid observation')
 m=dict(VM=local(home/'private/enrollment-pin.json')['VM'],UEID=local(d/'identity/local')['claims'][0]['ueid'],
        GPU=o['GPU'],Node=node,UID=uid,Boot=o['Boot'],Container=o['ContainerID'],Cgroup=o['Cgroup'],Name='vllm',
        PodSpecHash=o['PodSpecHash'],Image=o['Image'].split('@sha256:')[1],Model=digest(audit.MODEL),RuntimeClass='nvidia',PID=o['PID'])
 saveb(w/'mapping',m)
 note('observed',leaf=m['Cgroup'],pid=m['PID'])
 return record,folder,o,m
def telemetry(w,arm,o):
 out=kub('-n aiops-system logs ds/h0-agent --tail=320')
 saveb(w/'agent',out)
 events=[]
 r=local(w/'result.json')
 for line in out.decode().splitlines():
  if not line.startswith('H0_DEVICE '):continue
  t,c,p,tid,mode,decision=map(int,line.split()[1:7])
  if c==int(o['Cgroup']) and p==tid==o['PID'] and r['begin']<=t<=r['end'] and line.endswith(' /dev/nvidia0'):
   events.append([t,c,p,tid,mode,decision])
 saveb(w/'events',events)
 require(len(events)==1 and events[0][4]==1,'event not attributable')
 allow=arm=='grant'
 matched=events[0][5]==int(not allow) and (r['fd']>=0 and r['errno']==0 if allow else r['fd']==-1 and r['errno']==1)
 note('device-result',arm=arm,errno=r['errno'],mode=events[0][4],decision=events[0][5],matched=matched)
 require(matched,'unexpected effect')
def snapshot_maps(w):
 raw=sh("bpftool -j map show")
 saveb(w/'maps',raw)
 ans={}
 for k in ('cgroup_configs','file_rules'):
  ans[k],=[m['id'] for m in json.loads(raw) if m['name']==k]
 return ans
def path_hash(data):
 h=14695981039346656037
 for x in data.encode():
  h=((h^x)*1099511628211)%(2**64)
 return h
def decode(v):
 return bytes(int(b,0) if isinstance(b,str) else b for b in v)
def mapcheck(snap,leaf,arm):
 entry=snap['config']
 if 'formatted' in entry:entry=entry['formatted']
 val=entry['value']
 fields='enforcement_mode exec_default_allow file_default_allow net_default_allow device_default_allow benchmark_mode deny_override'.split()
 cfg=[val[k] for k in fields] if type(val)==dict else list(decode(val))[:7]
 require(cfg==[1,0,0,0,0,0,0],'unexpected enforcement config')
 seen={}
 for entry in snap['files']:
  x=entry.get('formatted',entry)
  k,v=x['key'],x['value']
  cid,h=(int(k['cgroup_id']),int(k['path_hash'])) if type(k)==dict else struct.unpack('<QQ',decode(k))
  if cid!=leaf:continue
  require(h not in seen,'duplicate hash')
  seen[h]=v['allow'] if type(v)==dict else decode(v)[0]
 paths=['/dev/null','/dev/nvidiactl']+(['/dev/nvidia0'] if arm=='grant' else [])
 require(seen=={path_hash(n):1 for n in paths},'unexpected rules')
def push(folder,items):
 code="""import os,json,sys,base64
os.umask(0o077)
for n,v in json.load(sys.stdin).items():
 with open(n+'.new','xb') as f:f.write(base64.b64decode(v,validate=True))
 os.replace(n+'.new',n)
"""
 sh('cd '+folder+';python3 -IB -c '+shlex.quote(code),wire({n:base64.b64encode(wire(x)).decode() for n,x in items.items()}))
def verify_policy(w,record,pin):
 for i in range(18):
  raw=kub('-n rg-h0 get runtimesecuritypolicies -o json')
  items=[x for x in json.loads(raw)['items'] if x['spec']['binding']['podUID']==record['uid']]
  p,=items
  saveb(w/('state-'+str(i)),p)
  s=p.get('status',{})
  gen=pin['leaf']['Generation']
  if (s.get('appliedPolicyGeneration')==gen and s.get('appliedCgroupIDs')==[str(pin['leaf']['Cgroup'])]
      and any(c['type']=='EnforcementReady' and c['status']=='True' and c.get('observedGeneration',gen)==gen for c in s.get('conditions',[]))):
   require(p['metadata']['generation']==gen and p['metadata']['uid']==local(w/'policy')['metadata']['uid'],'version drift')
   audit.verify((w/'token').read_bytes(),p['spec'],bytes.fromhex((d/'decision.pub').read_text()),pin,int(time.time()))
   saveb(w/'active',p)
   return
  time.sleep(.21)
 raise ValueError('enforcement not confirmed')

def control(w,arm,record,folder,o,m):
 maps=snapshot_maps(w)
 alloc=sha(wire(m))
 pin,trace=create_d(w,arm,m,alloc,record)
 require(m['Image']==audit.IMAGE.split('@sha256:')[1] and sha(wire(m))==pin['leaf']['AssignmentSHA256'],'different image or mapping')
 trust,statement=attestation(w,m,alloc,pin,trace)
 note('attested',arm=arm)
 require(observation(record)==o,'observation drift')
 push('/run/rg-h0-agent',{'tpm.json':trust,'permit.json':statement})
 verify_policy(w,record,pin)
 note('policy-applied',arm=arm)
 action='H0-device-positive' if arm=='grant' else 'H0-device-negative'
 link=key('transport.key')
 proc=dict(boot=o['Boot'],pid=o['PID'],leaf=int(o['Cgroup']),container_id=o['ContainerID'],process_start_ticks=o['StartTicks'])
 sh('test ! -e '+host+'/host.json;test ! -S /run/runtimeguard/h100-verifier.sock')
 push(host,{'host.json':dict(session=session,action=action,release_key=pub(link),deadline=statement['Body']['Expires'])})
 saveb(w/'channel-started',{})
 sh('systemctl start rg-h0-relay.service; for i in {1..30}; do test ! -S /run/runtimeguard/h100-verifier.sock || exit 0;sleep .05;done;exit 1')
 collect_t(w,record)
 expires=statement['Body']['Expires']
 cfg=dict(record,session=session,transport=pub(link),action=action,observation=o,release=pub(release),expiry=expires,maps=maps)
 saveb(w/'armed',cfg)
 tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 tls.minimum_version=ssl.TLSVersion.TLSv1_3
 tls.verify_mode=ssl.CERT_REQUIRED
 tls.load_verify_locations(cafile=str(cred/'controller-ca.pem'))
 tls.load_cert_chain(str(cred/'controller.pem'),str(cred/'controller.key'))
 with socket.socket() as server:
  server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
  server.bind(('127.0.0.1',19443))
  server.listen(1)
  require(expires-time.time()>=4,'insufficient margin')
  push(folder,{'armed.json':cfg})
  import device_authority
  prior=device_authority.exchange(server,tls,(cred/'client.sha256').read_text().strip(),channel.receive,w,session,proc,action,link,
     dict(T=sha((w/'with-T').read_bytes()),binding=trust['Binding'],assignment=alloc),expires)
  server.settimeout(6)
  tcp,_=server.accept()
  with tcp:
   tcp.settimeout(4)
   with tls.wrap_socket(tcp,server_side=True) as conn:
    require(sha(conn.getpeercert(binary_form=True))==(cred/'client.sha256').read_text().strip(),'bad client')
    req=channel.receive(conn,time.monotonic()+3)
    saveb(w/'req',req)
    before=sh('cat '+folder+'/before.json')
    saveb(w/'before.json',before)
    proc=dict(boot=o['Boot'],pid=o['PID'],leaf=int(o['Cgroup']),container_id=o['ContainerID'],process_start_ticks=o['StartTicks'])
    require(re.fullmatch('[a-f0-9]{64}',req['challenge']) and req==dict(stage='device-open',previous=prior,challenge=req['challenge'],session=session,observed=proc,gpu=o['GPU'],uid=o['UID'],digest=sha(before)),'identity mismatch')
    mapcheck(json.loads(before),int(o['Cgroup']),arm)
    now=int(time.time())
    require(now<expires-1,'expired')
    b=dict(request=req,path='/dev/nvidia0',operation='O_RDONLY',issued=now,expires=min(expires,now+4))
    sig=release.sign(b'RuntimeGuard/H0/device/v1\0'+channel.wire(b)).hex()
    reply=channel.wire(dict(body=b,signature=sig))
    with (w/'release').open('xb') as f:f.write(reply);f.flush();os.fsync(f.fileno())
    conn.sendall(reply+b'\n')
  for i in range(14):
   if sh('cd '+folder+';test ! -e complete || echo ok'):break
   time.sleep(.18)
  for n in ('result.json','after.json','last.json'):
   raw=sh('cd '+folder+';test ! -f '+n+' || cat '+n)
   if raw:saveb(w/n,raw)
  require((w/'result.json').exists() and local(w/'last.json')==o and (w/'after.json').read_bytes()==before,'incomplete control')
  progress()
def collect_t(w,record):
 for j in range(20):
  raw=kub('-n aiops-system get runtimeplacementevidences -o json')
  saveb(w/('reports-'+str(j)),raw)
  found=[x for x in json.loads(raw)['items'] if record['uid'] in str(x) and x.get('status',{}).get('signature')]
  if len(found)==1:break
  time.sleep(.18)
 if len(found)!=1:
  raise ValueError('report missing')
 proof=dict(local(w/'bundle'),T=found[0])
 saveb(w/'with-T',proof)
 run=subprocess.run([ctrl/'bin/check-bundle','-pins',w/'verifier','-pins-sha256',sha((w/'verifier').read_bytes()),'-bundle',w/'with-T'],capture_output=True,timeout=6)
 saveb(w/'checked-T',run.stdout)
 saveb(w/'error-T',run.stderr)
 status=found[0]['status']
 note('T',rc=run.returncode,seq=status.get('evidenceSequence'),auth=status.get('authorizationState'),state=status.get('conformance'))
 require(run.returncode==0 and status.get('conformance')=='conform' and status.get('authorizationState')=='authorized'
     and not status.get('lossUnknown') and not status.get('eventsDroppedSinceLastEvidence') and status.get('agentIntegrity',{}).get('imageDigest')==local(repo/'abi/agent.json')['image'],'unverified or negative T')
 require(judge_t(w,found[0],'pre-T')['authorized_and_compliant'] is True,'T before open')
def judge_t(w,item,name):
 saveb(w/(name+'.json'),item)
 area=base64.b64decode(local(w/'bundle')['TPM']['Public'],validate=True)
 require('000b'+sha(area)==local(w/'external')['KeyName'] and area[-68:-66]==area[-34:-32]==b'\0\x20','not certified P256')
 sec1=b'\4'+area[-66:-34]+area[-32:]
 ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),sec1)
 cmd=[ctrl/'bin/verify-evidence','-evidence-file',w/(name+'.json'),'-max-age','15s',
      '-p256-public-hex',sec1.hex(),'-policy-file',w/'active','-trust-binding-sha256',local(w/'external')['Binding']]
 out=subprocess.run(cmd,capture_output=True,timeout=5)
 saveb(w/(name+'-verdict'),out.stdout);saveb(w/(name+'-err'),out.stderr)
 verdict=json.loads(out.stdout)
 status=item['status']
 note('verdict',phase=name,valid=verdict.get('valid'),compliant=verdict.get('authorized_and_compliant'),sequence=status.get('evidenceSequence'),state=status.get('conformance'))
 require(verdict['valid'] is True and status['evidenceMode']=='real' and status['authorizationState']=='authorized'
   and not status.get('lossUnknown') and not status.get('eventsDroppedSinceLastEvidence')
   and status['agentIntegrity']==dict(imageDigest=local(repo/'abi/agent.json')['image'],digestVerified=True),'invalid T')
 return verdict
def post(w,o,arm):
 first=local(w/'with-T')['T']['status']
 key='deviceAccessAllowed' if arm=='grant' else 'deviceAccessDenied'
 for i in range(20):
  raw=kub('-n aiops-system get runtimeplacementevidences -o json')
  saveb(w/('post-'+str(i)),raw)
  item,=[x for x in json.loads(raw)['items'] if o['UID']==x['status'].get('podUID')]
  status=item['status']
  if status.get('behavior',{}).get(key,0)>first.get('behavior',{}).get(key,0):break
  time.sleep(.19)
 else:raise ValueError('missing T effect')
 verdict=judge_t(w,item,'post-T')
 require(status['evidenceSequence']>first['evidenceSequence'] and status['cgroupID']==o['Cgroup']
   and status['conformance']==('conform' if arm=='grant' else 'violation')
   and verdict['authorized_and_compliant']==(arm=='grant'),'unexpected T')
def clean(w):
 if not (w/'pod-record').exists():return
 record=local(w/'pod-record')
 pod=record['pod'];folder='/run/rg-h0/'+pod
 require(re.fullmatch('h0-(grant|withhold)-[a-f0-9]{8}',pod),'unsafe name')
 who=kub('-n rg-h0 get pod '+pod+' -o json --ignore-not-found')
 if not who:return
 require(json.loads(who)['metadata']['uid']==record['uid'],'wrong pod')
 saveb(w/'final-pod',who)
 saveb(w/'final-agent',kub('-n aiops-system logs ds/h0-agent --tail=230',check=False))
 saveb(w/'final-bridge',sh('journalctl -u '+pod+' --no-pager -o cat',check=False))
 saveb(w/'final-manager',kub('-n aiops-system logs deploy/h0-manager --tail=50',check=False))
 saveb(w/'final-policy',kub('-n rg-h0 get runtimesecuritypolicies -o json',check=False))
 saveb(w/'final-report',kub('-n aiops-system get runtimeplacementevidences -o json',check=False))
 for f in ('before.json','after.json','result.json','last.json'):
  raw=sh(f'cd {folder}; test ! -f {f} || cat {f}')
  if raw:saveb(w/('final-'+f),raw)
 if (w/'channel-started').exists():
  saveb(w/'final-channel',sh('journalctl -u rg-h0-relay.service --no-pager -o cat -n 10',check=False))
  sh('systemctl stop rg-h0-relay.service;cd '+host+'; if grep -Fq '+session+' host.json; then mv host.json '+folder+'/expired-host.json;fi; if test -S /run/runtimeguard/h100-verifier.sock; then unlink /run/runtimeguard/h100-verifier.sock;fi')
 sh('touch '+folder+'/finish')
 if (w/'decision').exists():
  decision='d-'+pod
  dec=kub('-n rg-h0 get aiplacementdecision '+decision+' -o json --ignore-not-found')
  if dec:
   require(json.loads(dec)['spec']['targetRef']['name']==pod,'wrong D')
   kub('-n rg-h0 delete aiplacementdecision '+decision+' --wait=false')
 kub('-n rg-h0 delete pod '+pod+' --timeout=12s')
 sh('systemctl stop '+pod+'.service 2>/dev/null || true')
 note('removed',pod=pod)
 if (w/'observation').exists():
  leaf=int(local(w/'observation')['Cgroup'])
  snapshot=snapshot_maps(w)
  for j in range(12):
   raw=sh('for id in '+' '.join(str(x) for x in snapshot.values())+';do bpftool -j map dump id "$id"|python3 -c '+shlex.quote("import json,sys;print(json.dumps(json.load(sys.stdin)))")+';done')
   saveb(w/('cleanup-'+str(j)),raw)
   def matches(v):
    k=v.get('formatted',v)['key']
    if type(k)==dict:return int(k['cgroup_id'])==leaf
    if type(k)==int:return k==leaf
    return struct.unpack('<Q',decode(k)[:8])[0]==leaf
   if not any(matches(v) for line in raw.splitlines() for v in json.loads(line)):
    note('clean',leaf=leaf)
    return
   time.sleep(.5)
  raise ValueError('residual maps')
def one(arm):
 require(arm in ('grant','withhold') and valid()>240,'scope')
 progress()
 w=d/(arm+'-'+secrets.token_hex(3));w.mkdir()
 note('begin',name=w.name)
 try:
  record,folder,o,m=stage(w,arm)
  control(w,arm,record,folder,o,m)
  time.sleep(.5)
  telemetry(w,arm,o)
  post(w,o,arm)
 except Exception as exc:
  saveb(w/'error',traceback.format_exc().encode())
  note('abort',name=w.name,error=type(exc).__name__)
  raise
 finally:
  clean(w)
  progress()
if __name__=='__main__':
 lock=(d/'attempt.lock').open('a')
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 if sys.argv[1]=='identify':identify()
 else:one(sys.argv[1])
