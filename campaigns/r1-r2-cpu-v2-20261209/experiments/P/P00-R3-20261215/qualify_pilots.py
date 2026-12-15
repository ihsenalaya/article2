from analyze import *
import os
plan=load(frozen/'manifest.json')
tool=Path(os.environ['QCPU_BIN'])/'verify-evidence'
assert sha(tool)+'  images/verify-evidence' in (frozen/'checks/binaries.sha256').read_text().splitlines()
env=load(here/'enrolled.json')
result=dict(campaign=here.name,source=plan['production_source'],acquisition_sha256=sha(frozen/'acquisition.sha256'),formal_slots=0)
for tag in ['check-01','check-02']:
 d=here/'calibration'/tag
 subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
 assert sha(d/'public.hex')==sha(campaign/'qcpu/cloud/records/run-02/runtimeguard-worker-a/public.hex')
 for phase in ('before','after'):
  e=load(here/'between'/(tag+'-'+phase+'.json'))
  assert e['agent']==env['agent'] and e['agent']['restarts']==0
  assert e['snapshot']['maps']==env['maps']['maps'] and e['snapshot']['hooks']==env['maps']['hooks']
  assert not any(e['snapshot']['data'][k] for k in ('exec_rules','file_rules','net_rules'))
 with tempfile.TemporaryDirectory() as work:
  if tag=='check-02':
   row,chain,bounds,clock=audit(d,tool,Path(work))
   assert row['matches'] and row['clean'] and row['state']=='revoked'
   result[tag]=dict(profile='status',verified_reports=len(chain),controls=True,clean=True,exchanges=row['samples'])
  else:
   v=lines(d/'verdicts.jsonl')[0]
   app,rc,_=verify(tool,(d/'public.hex').read_text().strip(),Path(work),load(d/'T-before.json'),load(d/'P-before.json'),v['now']//10**9)
   assert v['verdict']==app and app['valid'] and app['authorized_and_compliant']
   result[tag]=dict(profile='positive repeat',receipts=len(lines(d/'receiver.jsonl')),clean=True,exchanges=len(lines(d/'anchors.jsonl')))
print(json.dumps(result))
if (here/'qualified.json').exists():assert load(here/'qualified.json')==result
else:(here/'qualified.json').write_text(json.dumps(result,indent=2)+chr(10))
