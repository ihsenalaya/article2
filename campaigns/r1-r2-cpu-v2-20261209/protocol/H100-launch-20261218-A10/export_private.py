import json,hashlib,sys
from pathlib import Path
import re,datetime as dt
sys.path.insert(0,str(Path(__file__).resolve().parent))
import assemble10
import retirement
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'H100-launch-20261218-A7'))
import bindings
def digest_bytes(b):return hashlib.sha256(b).hexdigest()
def utc(seconds):
 return dt.datetime.fromtimestamp(seconds,dt.timezone.utc).isoformat()
def require(ok,stage):
 if not ok: raise ValueError(stage)
def result_binding(w):
 import binding10 as b
 from prospective import witness
 read=lambda p:json.loads(p.read_bytes())
 sha=lambda p:digest_bytes(p.read_bytes())
 post=w/'postflight'
 ob=read(w/'observation')
 m=read(w/'mapping')
 old=read(w/'verifier')['Session']
 for f in ('checkpoint-start','checkpoint-finish','final-pod'):
  witness((w/f).read_bytes(),ob['UID'],ob['ContainerID'])
 facts=read(post/'cuda')
 b.validate(facts,ob,m,old,(w/'result').read_bytes())
 session=b.derive(old,facts,(post/'salt').read_bytes())
 require(session==read(post/'session')==read(post/'verifier')['Session'],'result challenge context')
 sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'H100-R4-20261217'))
 # Compute the challenge over the exact ordered private fields without re-serializing T.
 raw=(post/'session').read_bytes()
 challenge=digest_bytes(b'{"Domain":"RuntimeGuard/session/v1","Session":'+raw+b'}')
 actual=read(post/'external')
 rec,=read(post/'record')
 nv=read(post/'nvml')
 report=b.check_quote(nv,facts,challenge,read(w/'nvml'))
 require(rec==dict(arch='HOPPER',nonce=challenge,evidence=nv['attestationReport'],certificate=nv['attestationCertChain'])
         and digest_bytes(report)==read(post/'raw-hash')['report_sha256'],'record substitution')
 require(challenge==actual['Challenge'] and actual['KeyName']==old['KeyName'] and
         actual['Assignment']==sha(w/'mapping') and actual['Evidence']==sha(post/'bundle') and
         actual['hardware_verified'] is False and actual['may_release'] is False,'result verifier')
 fix=read(post/'nras/fixture.json')
 require(fix['UEID']==m['UEID']==read(w/'nras/fixture.json')['UEID'] and
         fix['Device']==read(post/'bundle')['DeviceToken'] and fix['Overall']==read(post/'bundle')['OverallToken'],'NRAS drift')
 require(read(w/'corroborated')==dict(cuda_nvml_assignment=True,live_compute_pid=True,challenge=challenge,
              result=facts['result'],proof=sha(post/'external'),release=False),'changed receipt')
 return dict(corroborated=True,live_pid=facts['pid'],leaf=facts['leaf'],gpu_sha256=digest_bytes(facts['uuid'].encode()),
      assignment=facts['assignment'],result=facts['result'],report_sha256=digest_bytes(report),
      challenge_sha256=digest_bytes(challenge.encode()),vendor_signed_scheduler_identity=False,
      evidence=actual['Evidence'],verdict=sha(post/'external'),release=False)

def failed_output(d,w,rows,denied):
 """Describe the held run without accepting it. No combined postflight receipt exists."""
 import binding10 as b
 from prospective import witness
 read=lambda p:json.loads(p.read_bytes())
 sha=lambda p:digest_bytes(p.read_bytes())
 post=w/'postflight'
 q=d/'historical-nras'
 ob=read(w/'observation')
 for f in ('checkpoint-start','checkpoint-finish','final-pod'):
  witness((w/f).read_bytes(),ob['UID'],ob['ContainerID'])
 facts=read(post/'cuda')
 old=read(w/'verifier')['Session']
 b.validate(facts,ob,read(w/'mapping'),old,(w/'result').read_bytes())
 session=b.derive(old,facts,(post/'salt').read_bytes())
 require(session==read(post/'session'),'historical session')
 nonce=digest_bytes(b'{"Domain":"RuntimeGuard/session/v1","Session":'+(post/'session').read_bytes()+b'}')
 report=b.check_quote(read(post/'nvml'),facts,nonce,read(w/'nvml'))
 history=read(q/'historical-result')
 fix=read(q/'nras/fixture.json')
 require(fix['Nonce']==nonce and fix['UEID']==read(w/'mapping')['UEID'] and
         history['source_report_sha256']==digest_bytes(report) and history['response_sha256']==sha(q/'nras/response.json')
         and sha(q/'record')==sha(post/'record') and sha(q/'raw-hash')==sha(post/'raw-hash')
         and not (w/'corroborated').exists() and not (post/'external').exists(),'retrospective scope')
 cut=read(w/'result-boundary.json')
 n=cut['sequence']
 retirement.validate(rows[:n],cut)
 area=w/'archive'/ob['UID']
 items=[read(p) for p in sorted(area.glob('*.published.json'))]
 retirement.identity(items,cut)
 require(all(t['verified_live'] for t in rows[:n]) and sha(w/'result')==cut['result_sha256'],'prefix')
 try:retirement.validate(rows,cut)
 except ValueError as exc:require(str(exc)=='invalid or nonconforming T','unexpected terminal criterion')
 else:raise ValueError('hold not reproduced')
 require(b'invalid or nonconforming T' in (d/'step-vllm.err').read_bytes(),'different live failure')
 log=(d/'archive-closed-agent.log').read_text().splitlines()
 matches=[x for x in log if 'cgroupID='+str(ob['Cgroup'])+' via=poll clock=CLOCK_MONOTONIC ' in x
          and 'msg="cgroup invalidation"' in x and 'clean=true' in x]
 line,=matches
 start,end=map(int,re.search(r'before_ns=(\d+) after_ns=(\d+)',line).groups())
 require(all(int(ob['PID'])==pid and t>end for t,pid,*_ in denied),'unattributed refusal')
 keys=('verdict','signatures_valid_at_receipt','challenge_echo_match','device_digest_match',
       'local_identity_and_versions_match','historical_capture','fresh_hardware_session','pod_binding','may_release',
       'received','source_report_sha256','response_sha256','token_count')
 return dict(live_prefix=n,challenge_sha256=digest_bytes(nonce.encode()),live_pid=facts['pid'],
      result=facts['result'],gpu_sha256=digest_bytes(facts['uuid'].encode()),
      invalidation_begin_ns=start,invalidation_end_ns=end,first_denial_delta_ns=min(t for t,*_ in denied)-end,
      historical={k:history[k] for k in keys},postflight_joint_verification=False,
      recorded_failure_sha256=sha(d/'step-vllm.err'),historical_check_sha256=sha(q/'historical-result'))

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
  version=assemble10.PROFILE if kind in ('transformers','vllm') else None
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
  timeline=[dict(at=e['at'],event=e['event']) for e in events_this if e['event'] in {'begin','begin-model','pod','observed','scheduled','held','D-P','attested','policy-applied','verified-before-exec','protected-launch','loading','sentinel','result-fenced','result-attested','device-result','removed','archived','clean'}]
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
      "client":assemble10.MARK,"backend":"Using FLASH_ATTN attention backend","version":"Using FlashAttention version 3",
      "skipped":"Skipping FlashInfer autotune because it is disabled.",
      "cc_copy":"NVIDIA Confidential Computing detected; using explicit host-to-device copies"}.items()}
   if 'backend-markers' in commitments:require(markers==read(w/'backend-markers'),'markers')
  profile_inputs=None
  if version:
   def approved(spec):
    require(spec['runtimeClassName']=='nvidia','runtime drift')
    ctr,=spec['containers']
    require(ctr['image']==assemble10.original.IMAGE and ctr['securityContext']['readOnlyRootFilesystem'] is True,'image or access drift')
    values={}
    for entry in ctr['env']:
     if entry['name'] not in {*assemble10.PINS,*assemble10.original.RUNTIME,'RG_H0_PROFILE','RG_H0_STACK_SHA256'}:continue
     require(entry['name'] not in values,'duplicate environment name')
     values[entry['name']]=entry['value']
    return values
   requested=approved(read(w/'manifest')['spec'])
   held=read(w/'held-pod')
   require(held['metadata']['uid']==uid and approved(held['spec'])==requested,'held environment drift')
   pin=requested['RG_H0_STACK_SHA256']
   require(digest_bytes(pin.encode())==frozen['stack-pin']==frozen['assets/stack-pin'],'pin drift')
   require(requested==dict(assemble10.original.RUNTIME,**assemble10.PINS,RG_H0_PROFILE=version,RG_H0_STACK_SHA256=pin),'profile inputs')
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
  post=result_binding(w) if version and status==0 else None
  for f in ['checkpoint-start','checkpoint-finish','corroborated','nvml','postflight/cuda','postflight/record','postflight/session','postflight/nvml','postflight/bundle','postflight/verifier','postflight/external','postflight/nras/fixture.json','postflight/salt','postflight/raw-hash']:
   if (w/f).is_file():commitments[f]=digest_bytes((w/f).read_bytes())
  row=dict(id=name,output_witness=post,launch=profile_inputs,proofs=proofs,engine=kind,profile=version,controller_sha256=frozen["admit6.py"] if version else None,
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
  if kind=='vllm' and status!=0:row['hold']=failed_output(d,w,r,errors)
  rows.append(row)
 lease=read(d/'lease.json')
 close,=[e for e in events if e['event']=='off']
 host=read(d/'host-verified') if (d/'host-verified').exists() else {}
 frozen=read(d/'frozen.sha256.json')
 status={f.stem[5:]:read(f) for f in d.glob('step-*.rc')}
 cache=read(d/'host-cache')
 return dict(schema='H0-A10/1',created=utc(lease['start']),guard=utc(lease['deadline']),cap=utc(lease['expires']),
   independent=read(d/'view.json'),off=close,restored=next((e['at'] for e in events if e['event']=='restored'),None),
   loaded_agent_sha256=(d/'archive-closed-exe-agent.out').read_text().split()[0],
   host_files=host.get('binaries',{}),map_ids=identity['maps'],identity_sha256=digest_bytes((d/'archive-opened-identity').read_bytes()),
   profile=assemble10.PROFILE,stages=status,exit=read(d/'driver.rc'),frozen=frozen,
   timeline=[dict(at=e['at'],event=e['event']) for e in events],
   cache={k:cache[k] for k in ('cc','secure_boot','model_checked','v2','image')},
   signed_inputs={k:digest_bytes((d/k).read_bytes()) for k in ('events.jsonl','review.json','frozen.sha256.json','host-cache','view.json','archive-closed-agent.log')},
   comparison=read(d/'comparison.json') if (d/'comparison.json').exists() else None,
   rows=rows)

if __name__=="__main__":
 print(json.dumps(build(Path(sys.argv[1])),sort_keys=True,indent=2))
