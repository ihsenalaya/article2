"""Read-only MIG inspection. No partition, driver, runtime or firmware changes."""
import json,re,subprocess
def query(*args):
 p=subprocess.run(["nvidia-smi",*args],capture_output=True,text=True,timeout=12)
 return p.returncode,(p.stdout+p.stderr).strip()
def need(x):
 if not x:raise RuntimeError('unrecognized host or response')
rc,info=query('--query-gpu=name,driver_version,mig.mode.current,mig.mode.pending','--format=csv,noheader')
need(rc==0 and len(info.splitlines())==1)
gpu,driver,current,pending=[a.strip() for a in info.split(',')]
need(gpu=='NVIDIA H100 NVL' and driver=='595.91.07')
rc,cc=query('conf-compute','-f')
need(rc==0 and re.search(r'CC status:\s+ON\b',cc))
rc,ls=query('-L')
need(rc==0 and ls.count('GPU 0:')==1)
rc,q=query('-q')
need(rc==0)
section=re.search(r'(?im)^\s*MIG Mode\s*\n\s*Current\s*:\s*([^\n]+)\n\s*Pending\s*:\s*([^\n]+)',q)
def normalize(val):
 return 'N/A' if val.strip() in ('[N/A]','N/A') else val.strip()
if section:need(normalize(section[1])==normalize(current) and normalize(section[2])==normalize(pending))
out=dict(gpu=gpu,driver=driver,confidential_mode='ON',current=current,pending=pending,detail_agrees=bool(section),
         visible_instances=len(re.findall(r'(?m)^\s*MIG\s+',ls)),read_only=True)
for command,field in [('-lgip','profile_inventory'),('-lgi','gpu_instances'),('-lci','compute_instances')]:
 rc,body=query('mig','-i','0',command)
 profiles=sorted(set(re.findall(r'\b[0-9]+g\.[0-9]+gb(?:\+me)?\b',body)))
 state='listed' if not rc else 'unavailable'
 for key,value in [('no mig-supported devices','unsupported'),('not supported','unsupported'),('not enabled','not enabled'),('disabled','disabled'),('no gpu instances','empty'),('no compute instances','empty'),('insufficient permissions','permission denied')]:
  if key in body.lower():state=value;break
 out[field]=dict(exit_code=rc,result=state,profiles=profiles)
print(json.dumps(out,sort_keys=True,indent=2))
