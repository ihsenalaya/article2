set -euo pipefail
sha256sum --quiet -c assets.sha256
python3 -B - <<'PY'
import os,json,hashlib,subprocess
from pathlib import Path
import guard6
pin=Path("stack-pin").read_text()
guard6.verify_stack(Path('verified'),pin)
def cmd(*args):
 return subprocess.check_output(args,timeout=10)
def get(*args):
 return json.loads(cmd("k3s","kubectl","--request-timeout=8s","get",*args,"-o","json"))["items"]
def ident():
 maps=json.loads(cmd("bpftool","-j","map","show"))
 ids={}
 for key in ("exec_rules","file_rules","net_rules","cgroup_configs"):
  ids[key],=[i["id"] for i in maps if i.get("name")==key]
  assert type(ids[key])==int and ids[key]>0
 return ids
ids=ident()
counts={}
for k,num in ids.items():
 rows=json.loads(cmd("bpftool","-j","map","dump","id",str(num)))
 assert rows==[]
 counts[k]=len(rows)
hooks={r.get('prog_id') for r in json.loads(cmd('bpftool','-j','link','show'))}
names=sorted({r['name'] for r in json.loads(cmd('bpftool','-j','prog','show')) if r['type']=='lsm' and r['id'] in hooks})
assert {'lsm_exec','lsm_file_open','lsm_connect'}<=set(names)
assert not get('pods,runtimesecuritypolicies,aiplacementdecisions','-n','rg-h0')
ctrl={}
for role in ('agent','manager'):
 obj,=get('pod','-l','app.kubernetes.io/name=h0-'+role,'-n','aiops-system')
 assert obj["metadata"]["annotations"]["runtimeguard.io/h0-session"]==json.loads(Path("env.json").read_bytes())['H0_SESSION']
 s,=obj["status"]["containerStatuses"]
 assert s["ready"] and s["restartCount"]==0
 cid=s['containerID'].split('://')[1]
 cr=json.loads(cmd('k3s','crictl','inspect',cid))
 assert cr["status"]["id"]==cid
 pid=int(cr['info']['pid'])
 assert cid in Path(f'/proc/{pid}/cgroup').read_text()
 assert obj['spec']['containers'][0]['image']==Path('image-'+role).read_text().strip()
 ctrl[role]=dict(restarts=s["restartCount"],hash=cmd('sha256sum',f'/proc/{pid}/exe').decode().split()[0])
assert ident()==ids
print(json.dumps(dict(programs=names,rows=counts,stack=pin,controllers=ctrl)))
PY
