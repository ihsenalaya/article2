import json,hashlib,sys
from pathlib import Path
import re,datetime as dt
sys.path.insert(0,str(Path(__file__).resolve().parent))
import assemble9
import retirement
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'H100-launch-20261218-A7'))
import bindings
def digest_bytes(b):return hashlib.sha256(b).hexdigest()
def utc(seconds):
 return dt.datetime.fromtimestamp(seconds,dt.timezone.utc).isoformat()
def require(ok,stage):
 if not ok: raise ValueError(stage)
def build(d):
 read=lambda p:json.loads(p.read_bytes())
 events=list(map(json.loads,(d/'events.jsonl').read_text().splitlines()))
 starts=[i for i,e in enumerate(events) if e['event'] in ['begin','begin-model']]
 trials={item['trial']:item['reports'] for item in read(d/'review.json')}
 require(len(trials)==len(starts)==len(list(d.glob('*/pod-record'))),'lost trial')
 identity=read(d/'archive-opened-identity')
 require(read(d/'archive-closed-identity')==identity,'changed boot or agent')
 rows=[]
 for pos,start in enumerate(starts):
  events_this=events[start:starts[pos+1] if pos+1<len(starts) else len(events)]
  record=events[start];name=record['name']
  kind=name.split('-')[0]
  require(re.fullmatch(r'(grant|withhold|transformers|vllm)-[0-9a-f]{6,8}',name),'unexpected ID')
  w=d/name
  ob=read(w/'observation')
  uid=ob['UID']
  require(uid==read(w/'pod-record')['uid'] and ob['Boot']==identity['boot'],'identity')
  version=assemble9.PROFILE if kind in ('transformers','vllm') else None
  frozen=read(d/'frozen.sha256.json')
  r=trials[name]
  for t in r:
   published=w/'archive'/uid/f"{t['sequence']:020d}.published.json"
   require(digest_bytes(published.read_bytes())==t['sha256'],'changed T')
   t['authorization']=read(published)['status']['authorizationState']
  result=read(w/'result') if (w/'result').is_file() else None
  if kind in ('grant','withhold'):
   event,=[e for e in events_this if e['event']=='device-result']
   actual=read(w/'final-result.json')
   require(actual['errno']==event['errno'] and event['matched'],'return disagreement')
   verdict=read(w/'post-T-verdict')
   result={k:event[k] for k in ('decision','mode','matched','errno')}
   result.update({k:verdict[k] for k in ('valid','authorized_and_compliant')})
  errors=set()
  agent=w/('agent' if version else 'final-agent')
  closing_log=d/'archive-closed-agent.log'
  early=set(agent.read_text(errors='replace').splitlines())
  for line in early|set(closing_log.read_text(errors='replace').splitlines()):
   m=re.fullmatch(r'H0_DENY (\d+) (\d+) (\d+) (\d+) "(.*)"',line)
   if m and m[2]==str(ob['Cgroup']):
    path=m[5].replace(ob['ContainerID'],'<container>')
    require(re.fullmatch(r'[/a-zA-Z0-9_.\[\]:<>+-]*',path) and len(path)<=256,'unexpected path')
    errors.add((int(m[1]),int(m[3]),int(m[4]),path,line in early))
  removals=sorted(w.glob('removed-*.json'))
  require(len(removals)>=2 and all(set(read(f))==set(identity['maps']) and not any(read(f).values()) for f in removals[-2:]),'cleanup')
  files=['pod-record','mapping','observation','manifest','hook','lifecycle','token','payload','decision','pin','bundle','verifier','external','checked-T','active','final-pod','logs','agent','events','error','post-T-verdict','final-agent','final-result.json','removed-00.json','removed-01.json','result','end-to-end','backend-markers','held-pod','archive-last','tail','settled-tail','result-api-before','result-spool','result-boundary.json','pre-retirement-count']
  commitments={n:digest_bytes((w/n).read_bytes()) for n in files if (w/n).is_file()}
  timeline=[dict(at=e['at'],event=e['event']) for e in events_this if e['event'] in {'begin','begin-model','pod','observed','scheduled','held','D-P','attested','policy-applied','verified-before-exec','protected-launch','loading','sentinel','result-fenced','device-result','removed','archived','clean'}]
  life=[json.loads(line) for line in (w/'lifecycle').read_text().splitlines()] if 'lifecycle' in commitments else []
  transitions=[dict(at=x['utc'],state=x['status'],pid=x['pid']) for x in life if 'utc' in x and 'status' in x]
  payload=read(w/'payload')
  boundary=None
  status=read(d/('step-'+kind+'.rc'))
  if 'result-boundary.json' in commitments:
   cut=read(w/'result-boundary.json')
   fields=('sequence','high_water','report_sha256','result_sha256','output_ns','verified_ns','limit_ns',
           'binding','decision','policy','generation','digest','worker_read_ns','valid','authorized_and_compliant')
   boundary={k:cut[k] for k in fields}
   spool=read(w/'result-spool')
   before=read(w/'result-api-before')['status']
   require(before['podUID']==uid==cut['uid'] and before['monitorEpoch']==cut['epoch'] and
           spool['boot']==ob['Boot'] and spool['utc']==cut['worker_read_ns'] and
           max(spool['high'],before['evidenceSequence'])==cut['high_water'],'pre-fence')
   if status==0:
    retirement.verify_files(w,r)
    require(read(w/'end-to-end')==[{k:v for k,v in x.items() if k!='verification'} for x in r],'independent summary disagreement')
  elif version:require(status!=0,'missing model cut')
  for t in r:
   st=read(w/'archive'/uid/f"{t['sequence']:020d}.published.json")['status']
   t['heartbeat']=st['lastHeartbeat']
   t['issued']=st['signature']['issuedAt']
   t['denials']={k:st['behavior'].get(k,0) for k in ('execDenied','fileOpenDenied','deviceAccessDenied','connectDenied')}
   t['dropped']=st.get('eventsDroppedSinceLastEvidence',0)
   t['loss_unknown']=st.get('lossUnknown',False)
  markers=None
  if version and 'logs' in commitments:
   text=(w/'logs').read_text(errors='replace')
   markers={k:sign in text for k,sign in {
      "client":assemble9.MARK,"backend":"Using FLASH_ATTN attention backend","version":"Using FlashAttention version 3",
      "skipped":"Skipping FlashInfer autotune because it is disabled.",
      "cc_copy":"NVIDIA Confidential Computing detected; using explicit host-to-device copies"}.items()}
   if 'backend-markers' in commitments:require(markers==read(w/'backend-markers'),'markers')
  profile_inputs=None
  if version:
   def approved(spec):
    require(spec['runtimeClassName']=='nvidia','runtime drift')
    ctr,=spec['containers']
    require(ctr['image']==assemble9.original.IMAGE and ctr['securityContext']['readOnlyRootFilesystem'] is True,'image or access drift')
    values={}
    for entry in ctr['env']:
     if entry['name'] not in {*assemble9.PINS,*assemble9.original.RUNTIME,'RG_H0_PROFILE','RG_H0_STACK_SHA256'}:continue
     require(entry['name'] not in values,'duplicate environment name')
     values[entry['name']]=entry['value']
    return values
   requested=approved(read(w/'manifest')['spec'])
   held=read(w/'held-pod')
   require(held['metadata']['uid']==uid and approved(held['spec'])==requested,'held environment drift')
   pin=requested['RG_H0_STACK_SHA256']
   require(digest_bytes(pin.encode())==frozen['stack-pin']==frozen['assets/stack-pin'],'pin drift')
   require(requested==dict(assemble9.original.RUNTIME,**assemble9.PINS,RG_H0_PROFILE=version,RG_H0_STACK_SHA256=pin),'profile inputs')
   require(frozen['guard6.py']==frozen['assets/guard6.py'],'host guard')
   profile_inputs=dict(requested=requested,held_checked=True,guard_sha256=frozen['guard6.py'])
  proofs=[]
  for x in [w]+sorted(w.glob('reattest-*')):
   if not (x/'external').is_file():continue
   verified=read(x/'external')
   require(verified['Assignment']==digest_bytes((w/'mapping').read_bytes()) and
           verified['Evidence']==digest_bytes((x/'bundle').read_bytes()) and
           verified['KeyName']==read(w/'external')['KeyName'] and
           verified['hardware_verified'] is False and verified['may_release'] is False,'external evidence')
   proofs.append(dict(evidence=verified['Evidence'],verdict=digest_bytes((x/'external').read_bytes()),
                      challenge_sha256=digest_bytes(verified['Challenge'].encode())))
  stop_facts=None
  if kind=='vllm':
   status0,=read(w/'final-pod')['status']['containerStatuses']
   stop=status0['state']['terminated']
   before=read(w/'result-api-before')['status']
   spool=read(w/'result-spool')
   require(spool['boot']==ob['Boot'] and before['podUID']==uid,'checkpoint target')
   samples=[]
   for file in sorted(w.glob('result-tip-*')):
    tip=read(file)['status']
    n=tip['evidenceSequence']
    pub=read(w/'archive'/uid/f'{n:020d}.published.json')['status']
    require(tip==pub and tip['podUID']==uid,'API mismatch')
    samples.append(dict(sequence=n,commitment=digest_bytes(file.read_bytes())))
   log=closing_log.read_text().splitlines()
   invalidation,=[z for z in log if 'msg="cgroup invalidation"' in z and
                ('cgroupID='+str(ob['Cgroup'])+' via=gpu-apply-error') in z]
   plan,=[z for z in log if read(w/'pod-record')['pod'] in z and 'error="unconfirmed GPU leaf or TPM pin"' in z]
   require('clean=true' in invalidation,'invalidation cleanup')
   stop_facts=dict(api_before=before['evidenceSequence'],worker_read_ns=spool['utc'],
       prepared_high=spool['high'],observations=samples,finished_at=stop['finishedAt'],
       exit_code=stop['exitCode'],retirement_gate='unconfirmed GPU leaf or TPM pin',
       plan_time=plan.split()[0].split('=')[1],leaf_invalidation=invalidation.split()[0].split('=')[1])
  row=dict(id=name,checkpoint_attempt=stop_facts,launch=profile_inputs,proofs=proofs,engine=kind,profile=version,controller_sha256=frozen["admit6.py"] if version else None,
    profile_sha256=frozen["h0profile.py"] if version else None,
    workload_uid_sha256=digest_bytes(uid.encode()),container_sha256=digest_bytes(ob['ContainerID'].encode()),gpu_sha256=digest_bytes(ob['GPU'].encode()),
    pid=ob['PID'],leaf=int(ob['Cgroup']),generation=read(w/'pin')['leaf']['Generation'] if 'pin' in commitments else None,
    public_policy_hash=payload['policy_hash'],lifecycle=transitions,timeline=timeline,commitments=commitments,
    signatures=read(w/'checked-T') if 'checked-T' in commitments else None,
    independent_reattestations=len(list(w.glob('reattest-*/external'))),
    denied=[dict(monotonic_ns=t,pid=p,kind=k,path=n,seen_early=early_hit) for t,p,k,n,early_hit in sorted(errors)],
    reports=r,result=result,cleanup=True,
    binding=bindings.verify(w) if (w/'with-T').exists() else None,
    markers=markers,
    boundary=boundary,controller_verified=status==0 and (w/'end-to-end').exists(),
    command_status=status)
  rows.append(row)
 lease=read(d/'lease.json')
 close,=[e for e in events if e['event']=='off']
 host=read(d/'host-verified') if (d/'host-verified').exists() else {}
 frozen=read(d/'frozen.sha256.json')
 status={f.stem[5:]:read(f) for f in d.glob('step-*.rc')}
 cache=read(d/'host-cache')
 return dict(schema='H0-A9/1',created=utc(lease['start']),guard=utc(lease['deadline']),cap=utc(lease['expires']),
   independent=read(d/'view.json'),off=close,restored=next((e['at'] for e in events if e['event']=='restored'),None),
   loaded_agent_sha256=(d/'archive-closed-exe-agent.out').read_text().split()[0],
   host_files=host.get('binaries',{}),map_ids=identity['maps'],identity_sha256=digest_bytes((d/'archive-opened-identity').read_bytes()),
   profile=assemble9.PROFILE,stages=status,exit=read(d/'driver.rc'),frozen=frozen,
   timeline=[dict(at=e['at'],event=e['event']) for e in events],
   cache={k:cache[k] for k in ('cc','secure_boot','model_checked','v2','image')},
   signed_inputs={k:digest_bytes((d/k).read_bytes()) for k in ('events.jsonl','review.json','frozen.sha256.json','host-cache','view.json','archive-closed-agent.log')},
   comparison=read(d/'comparison.json') if (d/'comparison.json').exists() else None,
   rows=rows)

if __name__=="__main__":
 print(json.dumps(build(Path(sys.argv[1])),sort_keys=True,indent=2))
