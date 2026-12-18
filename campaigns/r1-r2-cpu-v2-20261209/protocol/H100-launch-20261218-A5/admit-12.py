"""One external H0 controller, same Pod throughout the handoff. No E10."""
from device_batch import *
import authority as au
import secure_transport as tls5
import reports
import render
import h0profile as policy
from pathlib import Path
import tempfile
BASE=Path(path)
def journal(w,kind,value):
 saveb(w/(kind+'-'+str(time.time_ns())),value)
def word(v):
 return int(v,0) if isinstance(v,str) else int(v)
def match_maps(m,leaf,pp):
 def rows(k):
  for r in m[k]:
   f=r.get('formatted',r);yield f['key'],f['value']
 def cid(k):
  return word(k['cgroup_id']) if isinstance(k,dict) else int.from_bytes(decode(k)[:8],'little')
 def allow(v):
  return word(v['allow']) if isinstance(v,dict) else decode(v)[0]
 c,=[v for k,v in rows('cgroup_configs') if (word(k) if isinstance(k,(str,int)) else cid(k))==leaf]
 fields='enforcement_mode exec_default_allow file_default_allow net_default_allow device_default_allow benchmark_mode deny_override'.split()
 require(([word(c[k]) for k in fields] if isinstance(c,dict) else list(decode(c))[:7])==[1,0,0,0,0,0,0],'inactive maps')
 for name,paths in [('file_rules',pp['fileAccess']['allowedPathPrefixes']+pp['deviceAccess']['allowedDevicePaths']),('exec_rules',pp['exec']['allowedPaths'])]:
  keys=[(word(k['path_hash']) if type(k)==dict else int.from_bytes(decode(k)[8:16],'little'),allow(v)) for k,v in rows(name) if cid(k)==leaf]
  require(sorted(keys)==sorted((policy.fnv(x),1) for x in paths),'map mismatch '+name)
 k,v=nextrow=[(k,v) for k,v in rows("net_rules") if cid(k)==leaf][0]
 require(len([1 for a,b in rows("net_rules") if cid(a)==leaf])==1 and allow(v)==1,'network count')
 addr,port=(word(k['dest_addr_v4']),word(k['dest_port'])) if type(k)==dict else struct.unpack('<IH',decode(k)[8:14])
 require(addr==int.from_bytes(socket.inet_aton('127.0.0.1'),'little') and port==0,'network destination')
 return sha(tls5.wire({k:sorted(v,key=tls5.wire) for k,v in m.items()}))
def verify_pending(m,leaf):
 for row in m['cgroup_configs']:
  r=row.get("formatted",row)
  k,v=r['key'],r['value']
  if (word(k) if type(k) in (str,int) else int.from_bytes(decode(k),'little'))==leaf:
   return (v['deny_override']==1 and v['enforcement_mode']==1) if type(v)==dict else decode(v)[0]==decode(v)[6]==1
 return False
def renew(message,clock,issued_until,prior,now):
 require(now>=clock and now<min(issued_until,prior['Body']['Expires']) and now-prior['Body']['Issued']<15,'renewal closed')
 for field in ('Session','PID','Boot','Container','Name','Leaf','KeyName','Binding','Decision','Policy','Challenge','Evidence'):
  require(prior['Body'][field]==message['Body'][field],'assignment changed')
 b=dict(message['Body'],Issued=now,Expires=min(issued_until,now+15))
 return dict(Body=b,Signature=ass.sign(b"RuntimeGuard/GPU/assignment/v1\0"+wire(b)).hex())
def check_guard():
 t=local(d/'lease.json')
 require(valid()>210 and local(d/'guard-active.json')['properties']['targetResourceId'].lower()==vm.lower(),'stop margin')
 require((d/'start').exists() and (d/'running').exists() and Path(sock).exists(),'transport unavailable')
def snapshot(w,record,pins,phase,seq=0,initial=False):
 q=dict(record,phase=phase,maps=pins['maps'],after=seq,initial=initial)
 raw=sh('cd '+path+';python3 -B sample.py',wire(q),timeout=11)
 journal(w,'sample',raw)
 return json.loads(raw)
def collect(w,x,epoch):
 r=x['chain'];tip=r['tip'];u=tip['status']['podUID']
 lookup=lambda file:base64.b64decode(r['reports'][file],validate=True)
 ob=local(w/'observation');proof=local(w/'external')
 area=base64.b64decode(local(w/'bundle')['TPM']['Public'],validate=True)
 require('000b'+sha(area)==proof['KeyName'] and area[-68:-66]==area[-34:-32]==b'\0\x20','agent key')
 point=(b'\x04'+area[-66:-34]+area[-32:]).hex()
 return reports.capture(w/'archive',lookup,tip,uid=ob['UID'],leaf=int(ob['Cgroup']),epoch=epoch,
          binding=proof['Binding'],exe=ctrl/'bin/verify-evidence',policy=w/'active',point=point)
def match(x,o,pins,p):
 y=x['ob']
 for field in ('Boot','Node','UID','ContainerID','Cgroup','PID','StartTicks','GPU','RuntimeClass','Image','PodSpecHash','PCI','CheckpointSHA256','Container','Namespace','Pod'):
  require(y[field]==o[field],'changed '+field)
 if y['Phase']=='running':
  require(y['ContainerDeviceObserved'] and x['hub'] and y['RestartCount']==0,'missing OCI peer')
 require(x['mount']==o['OCIConfigSHA256'] and x['btf'] and 'bpf' in x['lsms'] and {'lsm_exec','lsm_file_open','lsm_connect'}<=set(x['hooks']),'hook or mount changed')
 agent,=x['agent'];s0,=agent['status']['containerStatuses']
 require(agent['metadata']['uid']==pins['pod'] and s0['ready'] and s0['containerID']==pins['container'] and s0['restartCount']==0 and pins['boot']==y['Boot'],'agent drift')
 live,=x['policies']
 require(live['metadata']['uid']==p['metadata']['uid'] and live['metadata']['generation']==p['metadata']['generation'] and live['spec']==p['spec'],'P drift')
 au.gate.policy(live,o['Node'],o['UID'],int(o['Cgroup']),p['spec']['deviceAccess']['allowedDevicePaths'])
 return match_maps(x['maps'],int(o['Cgroup']),live['spec'])
def simulate_renewal(now):
 fields=('Session','PID','Boot','Container','Name','Leaf','KeyName','Binding','Decision','Policy','Challenge','Evidence')
 a={'Body':dict({x:x for x in fields},Issued=now,Expires=now+15)}
 assert renew(a,now,now+30,a,now+6)['Body']['Expires']==now+21
 for b,t in [(a,now+15),({'Body':dict(a['Body'],PID='no')},now+5)]:
  try:renew(a,now,now+30,b,t)
  except RuntimeError:continue
  raise ValueError('invalid renewal')

def model_decision(w,arm,m,alloc,record):
 now=int(time.time())
 target=dict(name=record['pod'],namespace='rg-h0')
 dec=dict(name='d-'+target['name'],namespace='rg-h0')
 leaf=dict(UID=m['UID'],Node=m['Node'],GPU=m['GPU'],AssignmentSHA256=alloc,ImageDigest=audit.IMAGE,
       ModelDigest=m['Model'],RuntimeClass='nvidia',PodSpecHash=m['PodSpecHash'],Cgroup=int(m['Cgroup']),Generation=1)
 pin=dict(target=target,decision=dec,leaf=leaf,agent=local(repo/'build.json')['image'])
 guide=local(d/'guest-identity')
 devices=guide['devices']
 rules=policy.signed(guide['python'],devices,guide['tools'])
 rules['gpu_access_request']=dict(assignment_sha256=alloc,allowed_device_paths=devices)
 payload=dict(decision_id=dec["name"],decision_version=1,decision_epoch=now,decision_nonce=secrets.token_hex(32),
    pod_uid=m["UID"],pod_spec_hash=m["PodSpecHash"],image_digest=audit.IMAGE,model_digest=m["Model"],
    node_identity=m["Node"],gpu_identity=m["GPU"],runtime_class="nvidia",evidence_hash=sha(wire(m)),
    policy_hash=digest(rules),issued_at=now-1,expires_at=now+480,**rules)
 tok=sign(w,payload)
 obj=dict(apiVersion='aiops.imperium.io/v1alpha1',kind='AIPlacementDecision',
  metadata=dict(**dec,annotations={'ai.sovereign.io/placement-token':tok.decode()}),
  spec=dict(targetRef=target,policyRef=dict(name='h0-device',namespace='rg-h0'),placementToken=dict(required=True,ttlSeconds=480)))
 saveb(w/'decision',obj)
 sh('k3s kubectl create -f -',wire(obj))
 sh("k3s kubectl -n rg-h0 patch aiplacementdecision "+dec['name']+" --subresource=status --type=merge -p "+shlex.quote(json.dumps(dict(status=dict(decision='allow',observedGeneration=1,nodeName=m['Node'])))))
 for _ in range(13):
  raw=sh('k3s kubectl -n rg-h0 get runtimesecuritypolicies -o json')
  candidates=[q for q in json.loads(raw)['items'] if q['spec'].get('binding',{}).get('podUID')==m['UID']]
  if len(candidates)==1:break
  time.sleep(.25)
 require(len(candidates)==1,'policy missing')
 p=candidates[0];saveb(w/'policy',p)
 leaf['Generation']=p['metadata']['generation']
 saveb(w/'pin',pin)
 trace=audit.verify(tok,p['spec'],bytes.fromhex((d/'decision.pub').read_text()),pin,int(time.time()))
 note('D-P',generation=leaf['Generation'],arm=arm)
 return pin,trace

def startpod(w,engine,pins):
 require(engine in ('transformers','vllm'),'unapproved engine')
 action='H0-'+engine
 node,=json.loads(kub('get nodes -o json'))['items']
 n=node['metadata']['name']
 public=key("launch-verifier.key")
 link=key('launch-transport.key')
 signed=local(d/'host-verified')
 guide=local(d/'guest-identity')
 require(sh("sha256sum /usr/bin/nvidia-ctk").decode().split()[0]=="ac1800e8379cca4380ea75bc70fc407c4b6124b6672cd9feb492cbafd3c5d02c",'NVIDIA helper drift')
 app=render.render(engine,n,guide['python'],signed['binaries']['dispatch.py'])
 pod=app['spec']
 name="rg-h0-"+engine+'-'+secrets.token_hex(4)
 app['metadata'].pop('generateName')
 app['metadata']['name']=name
 pod.pop("nodeName");pod['nodeSelector']={'kubernetes.io/hostname':node['metadata']['labels']['kubernetes.io/hostname']}
 pod['schedulingGates']=[dict(name='runtimeguard.io/verified')]
 pod.update(activeDeadlineSeconds=490,terminationGracePeriodSeconds=4)
 for vol in pod['volumes']:
  if vol["name"]=="locked":vol["hostPath"]["path"]=path+'/verified'
 ctr,=pod['containers']
 ctr['env'] += [dict(name=k,value=v) for k,v in dict(NVIDIA_DRIVER_CAPABILITIES="compute,utility",
   VLLM_HOST_IP="127.0.0.1",VLLM_WORKER_MULTIPROC_METHOD="spawn",GLOO_SOCKET_IFNAME="lo",NCCL_SOCKET_IFNAME="lo",
   OMP_NUM_THREADS="4",TOKENIZERS_PARALLELISM="false").items()]
 saveb(w/'manifest',app)
 created=json.loads(kub('create -o json -f -',wire(app)))
 uid=created['metadata']['uid']
 require(re.fullmatch('[a-f0-9-]{36}',uid) and created['spec']['schedulingGates']==pod['schedulingGates'],'reservation')
 record=dict(node=n,pod=name,uid=uid)
 saveb(w/'pod-record',record)
 hpin=dict(session=session,action=action,release_key=pub(link),verifier_key=pub(public),assignment_key=pub(ass),
   uid=uid,pod=name,namespace='rg-h0',decision_key=(d/'decision.pub').read_text().strip(),
   image=audit.IMAGE.split('@sha256:')[1],model=digest(audit.MODEL),nvidia_sha256=signed['nvidia_sha256'],
   hook_sha256=signed['binaries']['entry_state.py'],deadline=int(time.time()+78),args=ctr['command']+ctr['args'])
 sh('test ! -e '+host+'/host.json;test ! -e '+host+'/launch-private.json;mkdir -m700 '+path+'/'+uid+' /run/rg-h0/launch')
 push(host,{'host.json':hpin})
 patch=[dict(op='test',path='/metadata/uid',value=uid),dict(op='remove',path='/spec/schedulingGates')]
 kub('-n rg-h0 patch pod '+name+' --type=json -p '+shlex.quote(json.dumps(patch)))
 note('scheduled',engine=engine)
 raw=sh('cd '+path+'/'+uid+'; for i in {1..120};do if test -f seen;then cat seen;exit 0;fi; sleep .2;done;exit 75',timeout=29)
 saveb(w/'hook',raw);ob=json.loads(raw)['observed']
 proof=json.loads(raw)['after_nvidia']
 require(proof['status']=='created' and proof['id']==ob['container_id'] and proof['pid']==ob['pid'] and proof['boot']==ob['boot'],'not blocked after NVIDIA')
 first=snapshot(w,record,pins,"creating",initial=True)
 o=first['ob']
 saveb(w/'observation',o)
 require(o['GPU']==local(d/'identity/uuid') and o['PID']==ob['pid'] and o['UID']==uid and o['Node']==n and o['Image']==audit.IMAGE and o['Cgroup']==str(ob['leaf']) and o['Boot']==pins['boot'] and o['RuntimeClass']=='nvidia','assignment identity')
 m=dict(VM=local(home/'private/enrollment-pin.json')['VM'],UEID=local(d/'identity/local')['claims'][0]['ueid'],
        GPU=o['GPU'],Node=n,UID=uid,Boot=o['Boot'],Container=o['ContainerID'],Cgroup=o['Cgroup'],Name='vllm',
        PodSpecHash=o['PodSpecHash'],Image=o['Image'].split('@sha256:')[1],Model=digest(audit.MODEL),RuntimeClass='nvidia',PID=o['PID'])
 saveb(w/'mapping',m)
 note('held',engine=engine,leaf=o['Cgroup'])
 alloc=sha(wire(m))
 pin,trace=model_decision(w,engine,m,alloc,record)
 trust,statement=attestation(w,m,alloc,pin,trace)
 check_guard()
 # The grant file is absent or stale. Require an effective quarantine on this leaf first.
 quarantine=snapshot(w,record,pins,'creating')
 require(quarantine['ob']==o and verify_pending(quarantine['maps'],int(o['Cgroup'])),'provisional denial absent')
 peer=local(w/'external')
 until=statement['Body']['Expires']
 push('/run/rg-h0-agent',{'tpm.json':trust,'permit.json':statement})
 verify_policy(w,record,pin)
 active=local(w/'active');leaf=int(o['Cgroup'])
 epoch=None
 for i in range(7):
  first=snapshot(w,record,pins,'creating')
  if first['chain'] is not None:break
  time.sleep(.15)
 require(first['chain'] is not None,'no T before launch')
 current=first['chain']['tip']
 epoch=current['status']['monitorEpoch']
 match(first,o,pins,active)
 report=collect(w,first,epoch)
 proof=dict(local(w/'bundle'),T=current)
 saveb(w/'with-T',proof)
 run=subprocess.run([ctrl/'bin/check-bundle','-pins',w/'verifier','-pins-sha256',sha((w/'verifier').read_bytes()),'-bundle',w/'with-T'],capture_output=True,timeout=5)
 saveb(w/'checked-T',run.stdout);saveb(w/'error-T',run.stderr)
 require(run.returncode==0 and report['authorized_and_compliant'],'invalid T before loading')
 note('verified-before-exec',engine=engine,reports=report['count'])
 ctx=dict(session=session,node=n,boot=o['Boot'],gpu=o['GPU'],uid=uid,container_id=o['ContainerID'],
    agent_id=pins['container'],nonce=secrets.token_hex(32),decision_hash=trace['decisionHash'],policy_hash=trace['policyHash'],
    binding_hash=trust['Binding'],assignment_hash=alloc,attestation_hash=peer['Evidence'],image=audit.IMAGE,vllm='0.34.0',
    runtime_class='nvidia',leaf=leaf,generation=pin['leaf']['Generation'],deadline=until,pid=o['PID'],
    process_start_ns=ob['process_start_ticks']*10**9//guide['hz'],admission=pin,decision_key=hpin['decision_key'])
 client=dict(context=ctx,action=action,verifier_key=pub(public),assignment_key=pub(ass))
 hpin.update(deadline=until)
 hp=dict(hpin,epoch=epoch,clk_tck=guide['hz'],process_start_ticks=ob['process_start_ticks'])
 def inspect(stage):
  nonlocal report
  check_guard()
  phase="creating" if stage in ("prepare","confirm") else "running"
  x=snapshot(w,record,pins,phase,report['count'])
  mapid=match(x,o,pins,active)
  report=collect(w,x,epoch)
  api=x['chain']['tip']['status']
  require(report['valid'] and report['authorized_and_compliant'] and time.time()<until,'live T hold')
  b=dict(schema='rg-h100-enforce-v5',action=action,context=ctx,issued=int(time.time()),deadline=until,
   engine=engine,revision=au.gate.MODEL,manifest_sha256=au.gate.manifest(),active_lsms=x['lsms'],attached=sorted(au.gate.HOOKS),
   valid=report['valid'],authorized_and_compliant=report['authorized_and_compliant'],hardware_binding=peer['Binding']==report['binding_hash'],
   cc_on=guide['cc'],trusted_derive=trace['decisionHash']==report['decision_hash'],shutdown_protection=valid()>210,
   no_trace_loss=not (api.get('lossUnknown') or api.get('eventsDroppedSinceLastEvidence')),hook_mandatory=signed['config']==guide['runtime'],
   agent_live=pins['container']==x['agent'][0]['status']['containerStatuses'][0]['containerID'],
   provisional_deny=verify_pending(quarantine['maps'],leaf),independent_assignment=peer['Assignment']==alloc,
   secure_boot=guide['secure_boot'],fresh_attestation=until>time.time(),key_certified=peer['KeyName']==trust['KeyName'],
   private_network=guide['network'],cgroup_v2=guide['v2'],btf=x['btf'],map_readback=bool(mapid),
   map_enforcement=1,deny_override=0,benchmark_mode=0,policy=x['policies'][0],
   token=(w/'token').read_text(),paths=active['spec']['deviceAccess']['allowedDevicePaths'])
  return dict(body=b,permit=(w/'permit').read_bytes(),proof=peer,observed=ob,report=report,api_sequence=api['evidenceSequence'],
    api_payload_digest=api['signature']['payloadDigest'],immutable_model=guide['model_checked'] and x['mount']==o['OCIConfigSHA256'],
    native_hooks=set(x['hooks'])>=set(['lsm_exec','lsm_file_open','lsm_connect']),observed_oci_peer=phase=='creating' or x['hub'],
    fresh_assignment=x['ob']['ContainerID']==o['ContainerID'],shutdown_protected=valid()>210,
    mount_identity=x['mount']==o['OCIConfigSHA256'],gpu_controls_passed=local(d/'device-qualified')['pass'],
    no_pending_cleanup=local(d/'device-qualified')['maps']==pins['maps'],maps_sha256=mapid)
 runpath=Path(tempfile.mkdtemp(prefix='rg-a5-',dir='/tmp')).resolve()
 saveb(w/'socket-home',str(runpath).encode())
 saveb(runpath/'admission.json',tls5.wire(hpin))
 ledger=d/'used.db'
 auth=au.Authority(host=hp,client=client,observed=ob,ledger=ledger,inode=local(d/'ledger-inode'),release=link,verifier=public,inspect=inspect)
 push(host,{'host.json':hpin,'launch-private.json':{'observed':ob}})
 # The dispatch client hashes the exact canonical context bytes.
 sh('cd /run/rg-h0/launch;cat >context.json; chmod 0444 context.json;systemctl start rg-h0-relay.service rg-h0-live.service',tls5.wire(client))
 up=threading.Event()
 with concurrent.futures.ThreadPoolExecutor(2) as pool:
  task=pool.submit(au.serve,runpath,auth)
  job=pool.submit(tls5.serve,cred,runpath,on_listen=lambda _:up.set())
  require(up.wait(1.0) and time.time()<until-4,'transport not ready')
  sh('cd '+path+'/'+uid+';test -S /run/rg-h0/launch/control.sock;test -S /run/runtimeguard/h100-verifier.sock;touch armed')
  task.result()
  job.result()
 require(auth.i==5,'incomplete handoff')
 note('protected-launch',engine=engine)
 monitor(w,record,o,pins,active,epoch,auth.last,statement,m,pin,trace,engine)

def monitor(w,record,o,pins,active,epoch,report,first,m,pin,trace,engine):
 now=time.time()
 last=first
 hard=min(local(w/'payload')['expires_at'],int(now+200),local(d/'switch-deadline')-130)
 attested=first['Body']['Issued']
 tick=0
 while time.time()<hard-9 and valid()>210:
  check_guard()
  pod=record['pod']
  logs=kub('-n rg-h0 logs '+pod+' --tail=80',check=False)
  journal(w,'log',logs)
  if b'Traceback (most recent call last)' in logs or b'H0 held' in logs or b'CUDA error:' in logs:
   raise RuntimeError('engine error, stop')
  responses=[line for line in logs.splitlines() if line.startswith(b'{"engine":')]
  if responses:
   result,=responses
   saveb(w/'result',result)
   actual=json.loads(result)
   mod=au.gate.h0
   require(actual['labels']==mod.LABELS and actual['token_ids']==[[mod.LABEL_IDS[k]] for k in mod.LABELS] and actual['input_ids']==mod.fixed_ids() and actual['cuda_sentinel'] and actual['finite'] and actual['engine']==engine and actual['versions']==mod.resolved_stack()['packages'],'incorrect numerical result')
   note('sentinel',engine=engine,labels=actual['labels'])
   return
  x=snapshot(w,record,pins,"running",report['count'])
  match(x,o,pins,active)
  report=collect(w,x,epoch)
  require(report['valid'] and report['authorized_and_compliant'],'noncompliance during model load')
  now=int(time.time())
  if now-attested>=32:
   sub=w/('reattest-'+str(now));sub.mkdir()
   other,_=attestation(sub,m,sha(wire(m)),pin,trace)
   proof=local(sub/'external')
   require(other['KeyName']==first['Body']['KeyName'] and proof['Assignment']==sha(wire(m)) and proof['Challenge']!=first['Body']['Challenge'],'re-attestation drift')
   attested=now
   x=snapshot(w,record,pins,'running',report['count'])
   match(x,o,pins,active)
   report=collect(w,x,epoch)
   require(report['valid'] and report['authorized_and_compliant'],'unconfirmed device')
  now=int(time.time())
  if now-last['Body']['Issued']>=4:
   require(now-attested<50,'expired hardware evidence')
   last=renew(first,first['Body']['Issued'],hard,last,now)
   journal(w,'renewal',last)
   push('/run/rg-h0-agent',{'permit.json':last})
  if tick%6==0:
   note('loading',engine=engine,count=report['count'])
   progress()
  tick+=1
  time.sleep(.65)
 raise TimeoutError('model deadline')
def cleanup(w,pins):
 if not (w/'pod-record').exists():return
 r=local(w/'pod-record');name=r['pod']
 require(re.fullmatch(r'rg-h0-(transformers|vllm)-[0-9a-f]{8}',name),'unsafe pod')
 def dump(f,cmd):
  raw=sh(cmd,check=False);saveb(w/f,raw);return raw
 ctl='k3s kubectl --request-timeout=8s '
 live=json.loads(dump('final-pod',ctl+'-n rg-h0 get pod '+name+' -o json'))
 require(live['metadata']['uid']==r['uid'],'foreign UID')
 dump('lifecycle','cd '+path+'/'+r['uid']+';for f in entered seen oci-released start-once;do if test -f "$f";then cat "$f";echo;fi;done')
 dump('logs',ctl+'-n rg-h0 logs '+name)
 dump('agent',ctl+'-n aiops-system logs ds/h0-agent --tail=450')
 dump('services','journalctl -u rg-h0-live -u rg-h0-relay --no-pager -o cat -n 40')
 dump('hook-errors','cd '+path+'; if test -f runtime-errors; then cat runtime-errors;fi')
 dump('events',ctl+'-n rg-h0 get events -o json')
 dump('last-policy',ctl+'-n rg-h0 get runtimesecuritypolicies -o json')
 if (w/'decision').is_file():
  raw=kub('-n rg-h0 get aiplacementdecision d-'+name+' --ignore-not-found -o json')
  if raw:
   require(json.loads(raw)['spec']['targetRef']['name']==name,'unexpected D')
   kub('-n rg-h0 delete aiplacementdecision d-'+name+' --wait=false')
 sh(ctl+'-n rg-h0 delete pod '+name+' --wait=false; k3s kubectl --request-timeout=55s -n rg-h0 wait --for=delete pod/'+name+' --timeout=49s',timeout=64)
 sh('systemctl stop rg-h0-live.service rg-h0-relay.service;cd '+path+'/'+r['uid']+'; for i in '+host+'/host.json '+host+'/launch-private.json /run/rg-h0/launch /run/rg-h0-agent/tpm.json /run/rg-h0-agent/permit.json;do if test -e "$i";then mv "$i" .;fi;done; if test -S /run/runtimeguard/h100-verifier.sock;then unlink /run/runtimeguard/h100-verifier.sock;fi')
 try:
  raw=kub('-n aiops-system get runtimeplacementevidences -o json');saveb(w/'tail',raw)
  tips=[x for x in json.loads(raw)['items'] if x.get('status',{}).get('podUID')==r['uid']]
  if tips and (w/'active').is_file():
   tip,=tips
   n=tip['status']['evidenceSequence']
   root=w/'archive'/r['uid'];root.mkdir(parents=True,mode=0o700,exist_ok=True)
   get=collector.guest_reader(sh)
   for i in range(1,n+1):
    for stage in ('prepared','published'):
     f=root/('%020d.%s.json'%(i,stage))
     if not f.exists():reports.persist(f,get(r['uid']+'/'+f.name))
   collector.all_published(w,sh,r['uid'],n)
   note('archived',count=n)
 finally:
  collector.clean(sh,w,pins)
  progress()
def one_model(engine):
 check_guard()
 require(valid()>400+200 and local(d/'switch-deadline')-time.time()>200+200 and engine in ('transformers','vllm'),'time')
 pins=local(d/'archive-opened-identity')
 require(not any(collector.read_tables(sh,pins).values()),'unclean before model')
 progress()
 w=d/(engine+'-'+secrets.token_hex(4));w.mkdir()
 note('begin-model',name=w.name)
 try:
  startpod(w,engine,pins)
 except Exception:
  saveb(w/'error',traceback.format_exc().encode())
  raise
 finally:cleanup(w,pins)
 if engine=='transformers':write('reference.json',local(w/'result'))
 else:
  analysis=au.gate.h0.compare(local(d/'reference.json'),local(w/'result'))
  write('comparison.json',analysis)
  note('numerical-checks',n=analysis['numerical_controls'])
if __name__=='__main__':
 lock=(d/'attempt.lock').open('a')
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 one_model(sys.argv[1])
