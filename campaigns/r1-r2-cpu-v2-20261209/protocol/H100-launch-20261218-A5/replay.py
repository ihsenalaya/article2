"""Descriptive public replay only. No private signatures or cloud role are present."""
from pathlib import Path
import hashlib,json,sys,datetime as dt
here=Path(__file__).resolve().parent
result=here.parents[1]/'experiments'/'HCPU'/here.name
def check(ok,reason):
 if not ok: raise ValueError(reason)
def sha(f): return hashlib.sha256(f.read_bytes()).hexdigest()
def at(v):return dt.datetime.fromisoformat(v.replace('Z','+00:00'))
def inventory(root):
 entries={}
 for line in (root/'SHA256SUMS').read_text().splitlines():
  digest,n=line.split('  ',1)
  f=root/n
  check(f.resolve().is_relative_to(root) and n not in entries and f.is_file() and sha(f)==digest,'file identity '+n)
  entries[n]=digest
 check(set(entries)=={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name!='SHA256SUMS' and '__pycache__' not in p.parts},'inventory drift')
def replay(q,build):
 rows=q['rows']
 check(q['schema']=='H0-A5/1' and [r['engine'] for r in rows]==['grant','withhold']+['transformers']*8+['vllm']*6,'inventory')
 for k in ('id','workload_uid_sha256','leaf','container_sha256'):check(len(set(r[k] for r in rows))==16,'duplicate '+k)
 check(len(set(r['gpu_sha256'] for r in rows))==1,'GPU drift')
 check(build['binary_sha256']==q['loaded_agent_sha256'] and build['tree']==sha(here/'trees.h') and build['profile']==sha(here/'initial/profile.py'),'build drift')
 for n in ('handler.py','entry_state.py'):check(q['host_files'][n]==sha(here/n),'guard drift')
 off=q['off']
 check(q['independent']['status']==off['state']=='PowerState/deallocated' and at(q['created'])<at(q['restored'])<at(off['at'])<at(q['guard'])<at(q['cap']),'clock or power')
 check(abs(off['computeUSD']-6.98*off['seconds']/3600)<1e-4 and off['seconds']<3600 and off['computeUSD']<9,'budget')
 expected=[None,None]+[f'{i:02d}' for i in range(1,9)]+[f'{i:02d}' for i in range(8,14)]
 controllers={sha(p) for p in here.glob('admit-*.py')}
 check([r['profile'] for r in rows]==expected,'policy provenance')
 for r in rows:
  check(r['cleanup'] and {'removed-00.json','removed-01.json'}<=r['commitments'].keys(),'withdrawal')
  if r['profile']:
   check(r['profile_sha256']==sha(here/('policy-'+r['profile']+'.py')) and r['controller_sha256'] in controllers,'profile digest')
  signatures=r['signatures']
  if r['profile']=='02':
   check(not r['reports'] and not signatures and 'decision' not in r['commitments'],'unsigned case')
  else:
   check(signatures==dict(hardware_verified=False,may_release=False,signatures_consistent=True),'overclaim or changed signature result')
  for i,t in enumerate(r['reports'],1):
   check(i==t['sequence'] and t['valid'] is True and t['compliant']==(t['conformance']=='conform' and t['authorization']=='authorized'),'signature summary')
  if r['lifecycle']:
   o,=r['lifecycle']
   check(o['state']=='created' and o['pid']==r['pid'],'wrong process')
 for r,e in zip(rows[:2],[0,1]):
  v=r['result']
  check(v==dict(mode=1,decision=e,errno=e,matched=True,valid=True,authorized_and_compliant=e==0),'device control')
 check([i for i,r in enumerate(rows) if r['result'] is not None]==[0,1,9],'numerical coverage')
 ref=rows[9]
 check(not ref['denied'] and all(t['conformance']=='conform' for t in ref['reports']) and ref['reports'][-1]['authorization']=='revoked','reference T')
 sys.path.insert(0,str(here.parent/'H100-R3-20261217'))
 import h0
 n=ref['result']
 check(n['labels']==h0.LABELS and n['token_ids']==[[h0.LABEL_IDS[k]] for k in h0.LABELS] and n['input_ids']==h0.fixed_ids() and n['finite'] and n['cuda_sentinel'],'reference output')
 check({'/usr/bin/c++','/bin/sh'}<=set(t['path'] for t in rows[-1]['denied']),'missing incident')
 reports=[t for r in rows for t in r['reports']]
 check(len({t['sha256'] for t in reports})==len(reports)==210 and sum(t['verified_live'] for t in reports)==169,'report inventory')
 return dict(pods=len(rows),controls=2,transformers_prompts=4,vllm_prompts=0,signatures_in_private_replay=len(reports),
             live_checks=169,retrospective_only=41,compliant_and_authorized=sum(t['compliant'] for t in reports),
             clean=sum(r['cleanup'] for r in rows),hardware_qualified=False,H0='incomplete')
if __name__=='__main__':
 for folder in (here,result):inventory(folder)
 print(json.dumps(replay(json.loads((result/'events.json').read_bytes()),json.loads((result/'build.json').read_bytes())),sort_keys=True))
