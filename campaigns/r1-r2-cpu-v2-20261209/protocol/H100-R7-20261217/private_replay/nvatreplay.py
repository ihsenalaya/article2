"""Appraise a recorded SPDM sample outside the guest. Keep raw tokens and GPU identifiers private."""
from pathlib import Path
import datetime as dt, json, os, re, sys, subprocess, hashlib, time
def require(value, reason):
 if not value: raise ValueError(reason)
def utc(t):
 return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
STATE=Path(sys.argv[1]).resolve(strict=True)
d=STATE/'k1019'
os.umask(0o077)
require(not (STATE/'nvat/captured.json').exists(),'use fresh protected scratch directory')

import base64
src=json.loads((d/'gpu-direct.json').read_text())
challenge=json.loads((d/'gpu-direct-nonce.json').read_text())
nonce=challenge['nonce']
report=base64.b64decode(src['attestationReport'],validate=True)
require(report[4:36]==bytes.fromhex(nonce),'nonce input')
work=STATE/'nvat'
binary=work/'local/usr/bin/nvattest'
request=dict(arch='HOPPER',nonce=nonce,evidence=src['attestationReport'],certificate=src['attestationCertChain'])
cache=work/'captured.json'
cache.write_text(json.dumps([request]))
prefix='replay-'+str(time.time_ns())
env=dict(PATH='/usr/bin:/bin',HOME=str(work),LD_LIBRARY_PATH=str(work/'local/usr/lib/x86_64-linux-gnu'))
p=subprocess.run([str(binary),'--format','json','attest','--device','gpu','--verifier','local',
 '--nonce',nonce,'--gpu-evidence-source','file','--gpu-evidence-file',str(cache)],env=env,capture_output=True,timeout=90)
for ext,payload in [('json',p.stdout),('err',p.stderr)]:
 (work/(prefix+'.'+ext)).write_bytes(payload)
print(prefix,p.returncode,len(p.stdout),len(p.stderr))
sys.exit(p.returncode)
