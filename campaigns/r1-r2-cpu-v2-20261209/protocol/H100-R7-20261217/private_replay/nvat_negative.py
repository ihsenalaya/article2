"""Mutation controls on captured evidence, using NVIDIA's official offline verifier with its OCSP and RIM clients."""
from pathlib import Path
import datetime as dt, json, os, re, sys, subprocess, hashlib, time
def require(value, reason):
 if not value: raise ValueError(reason)
def utc(t):
 return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
STATE=Path(sys.argv[1]).resolve(strict=True)
d=STATE/'k1019'
os.umask(0o077)
require(not (d/'mutations-nvat.json').exists(),'use fresh protected scratch directory')

import base64
work=STATE/'nvat'
bin=work/'local/usr/bin/nvattest'
env=dict(PATH='/usr/bin:/bin',HOME=str(work),LD_LIBRARY_PATH=str(work/'local/usr/lib/x86_64-linux-gnu'))
orig=json.loads((work/'captured.json').read_text())[0]
nonce=orig['nonce']
summary=[]
for case in ['nonce','signature']:
 x=orig.copy()
 if case=='nonce':
  x['nonce']=('0' if nonce[0]!='0' else '1')+nonce[1:]
 else:
  buf=bytearray(base64.b64decode(x['evidence']))
  buf[-1]^=1
  x['evidence']=base64.b64encode(buf).decode()
 p=work/('mutation-'+case+'.json')
 p.write_text(json.dumps([x]))
 proc=subprocess.run([str(bin),'--format','json','attest','--device','gpu','--verifier','local',
 '--nonce',x['nonce'],'--gpu-evidence-source','file','--gpu-evidence-file',str(p)],env=env,capture_output=True,timeout=60)
 (work/('rejected-'+case+'.json')).write_bytes(proc.stdout)
 (work/('rejected-'+case+'.err')).write_bytes(proc.stderr)
 res=json.loads(proc.stdout)
 obs=dict(case=case,exit=proc.returncode,code=res.get('result_code'),reason=res.get('result_message','')[:94])
 print(obs,flush=True)
 require(proc.returncode!=0 and res.get('result_code') not in (0,None),'mutation accepted')
 summary.append(obs)
(d/'mutations-nvat.json').write_text(json.dumps(summary,indent=2))
