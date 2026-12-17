"""Re-evaluate the exact observed string. The acquired probe and its original output stay unchanged."""
import hashlib,sys,json
from pathlib import Path
import original_probe,host_probe
def require(x):
 if not x: raise ValueError('replay failed')
r=Path(sys.argv[1]).read_bytes()
d=json.loads(r)
o=d['observed']
require(original_probe.evaluate(o)==d)
require(o['ready']=='Confidential Compute GPUs Ready state: ready')
before=d['host_review']
new=host_probe.evaluate(o)
require(set(before)-set(new['host_review'])=={'gpu_ready_observed'})
require(new['setup_review']==d['setup_review'] and not new['may_start'] and not new['hardware_verified'])
tests={}
for expected,cases in [(True,['GPU Ready State: READY',o['ready'],'Ready state: ready']),(False,['','not ready','GPU Ready State: NOT READY','Confidential Compute GPUs Ready state: not ready','Confidential Compute GPUs Ready state: ready extra','Ready State: ready\nGPU Ready State: NOT READY'])]:
 for s in cases:
  found='gpu_ready_observed' not in host_probe.evaluate(dict(o,ready=s))['host_review']
  require(found==expected)
  tests[s]=found
print(json.dumps(dict(observation_sha256=hashlib.sha256(r).hexdigest(),raw_ready=o['ready'],before=before,after=new['host_review'],replayed_cases=tests,hardware_verified=False),sort_keys=True,indent=2))
