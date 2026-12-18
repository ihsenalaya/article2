"""Shorten post-observation collection. Preserve every snapshot and all verifier limits."""
import ast,sys
from pathlib import Path
import early
def render(original):
    src=early.render(original)
    start=src.index(" who=kub(",src.index("def clean(w):"))
    end=src.index(" if (w/'decision').exists():",start)
    block=""" # Fetch the same independent snapshots after post-T and before removal.
 commands={
  'pod':'k3s kubectl -n rg-h0 get pod '+pod+' -o json',
  'agent':'k3s kubectl -n aiops-system logs ds/h0-agent --tail=230',
  'bridge':'journalctl -u '+pod+' --no-pager -o cat',
  'manager':'k3s kubectl -n aiops-system logs deploy/h0-manager --tail=50',
  'policy':'k3s kubectl -n rg-h0 get runtimesecuritypolicies -o json',
  'report':'k3s kubectl -n aiops-system get runtimeplacementevidences -o json',
  'channel':'journalctl -u rg-h0-relay.service --no-pager -o cat -n 10',
  'decision':'k3s kubectl -n rg-h0 get aiplacementdecision d-'+pod+' -o json --ignore-not-found'}
 for filename in ('before.json','after.json','result.json','last.json'):
  commands[filename]='cd '+folder+'; test ! -f '+filename+' || cat '+filename
 code='''import json,sys,subprocess,base64,concurrent.futures
def read(kv):
 k,cmd=kv
 p=subprocess.run(["/bin/bash","-ec",cmd],capture_output=True,timeout=10)
 return k,[p.returncode,base64.b64encode(p.stdout).decode(),base64.b64encode(p.stderr).decode()]
with concurrent.futures.ThreadPoolExecutor(5) as pool:
 print(json.dumps(dict(pool.map(read,json.load(sys.stdin).items()))))
'''
 snapshot=sh('python3 -IB -c '+shlex.quote(code),wire(commands))
 saveb(w/'snapshots',snapshot)
 batch=json.loads(snapshot)
 require(batch.keys()==commands.keys(),'snapshot inventory')
 for label,(rc,value,error) in batch.items():
  saveb(w/('final-'+label),base64.b64decode(value,validate=True))
 require(local(w/'final-pod')['metadata']['uid']==record['uid'],'wrong pod')
 require(all(x[0]==0 for x in batch.values()),'incomplete capture')
 if (w/'channel-started').exists():
  sh('systemctl stop rg-h0-relay.service;cd '+host+'; if grep -Fq '+session+' host.json; then mv host.json '+folder+'/expired-host.json;fi; if test -S /run/runtimeguard/h100-verifier.sock; then unlink /run/runtimeguard/h100-verifier.sock;fi; touch '+folder+'/finish')
 else:sh('touch '+folder+'/finish')
"""
    src=src[:start]+block+src[end:]
    src=src.replace("  dec=kub('-n rg-h0 get aiplacementdecision '+decision+' -o json --ignore-not-found')","  dec=(w/'final-decision').read_bytes()")
    a=src.index(" if (w/'with-T').exists():",src.index("def clean(w):"))
    b=src.index(" collector.clean(",a)
    src=src[:a]+" try:\n"+''.join(' '+x for x in src[a:b].splitlines(True))+" finally:\n "+src[b:]
    ast.parse(src)
    return src
if __name__=="__main__":
    root=Path(sys.argv[1])
    with (root/"device_batch.py").open("x") as out:
        out.write(render((root/"device_control.py").read_text()))
