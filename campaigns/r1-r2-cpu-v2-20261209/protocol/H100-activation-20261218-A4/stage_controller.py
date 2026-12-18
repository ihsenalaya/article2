"""Produce a separate commissioning controller. No remote action or session credentials."""
from pathlib import Path
import sys
import shutil
import ast
HERE=Path(__file__).resolve().parent
OLD=HERE.parent/"H100-activation-20261218-A3"

def replace(src,a,b):
    if src.count(a)!=1:
        raise ValueError("unexpected A3 source: "+a[:40])
    return src.replace(a,b)

def build(out):
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    for name in ("reports.py","collector.py"):
        shutil.copyfile(HERE/name,out/name)
    shutil.copyfile(OLD/"device_authority.py",out/"device_authority.py")
    old=(OLD/"assignment_control.py").read_text()
    old=replace(old,"repo/'abi/agent.json'","repo/'build.json'")
    # The private adapter and trust pins must come from the new session.
    (out/"assignment_control.py").write_text(old)
    s=(OLD/"device_control.py").read_text()
    s=replace(s,"from assignment_control import *","from assignment_control import *\nimport collector")
    s=replace(s,"record['uid'] in str(x)","x.get('status',{}).get('podUID')==record['uid']")
    s=s.replace("repo/'abi/agent.json'","repo/'build.json'")
    s=replace(s," proof=dict(local(w/'bundle'),T=found[0])", """ tip=found[0]
 uid=record['uid']
 require(re.fullmatch('[a-f0-9-]{36}',uid),'uid')
 first=json.loads(collector.guest_reader(sh)(uid+'/00000000000000000001.published.json'))
 proof=dict(local(w/'bundle'),T=first)""")
    s=replace(s,"status=found[0]['status']","status=first['status']")
    s=replace(s,"judge_t(w,found[0],'pre-T')","judge_t(w,first,'pre-T')")
    s=replace(s,"def judge_t(w,item,name):", """ require(collector.drainer(w,sh,ctrl/'bin/verify-evidence',tip,status['monitorEpoch'])['authorized_and_compliant'],'unapproved tip')
def judge_t(w,item,name):""")
    s=replace(s," verdict=judge_t(w,item,'post-T')",""" receipt=collector.drainer(w,sh,ctrl/'bin/verify-evidence',item,first['monitorEpoch'])
 verdict=judge_t(w,item,'post-T')
 require(receipt['authorized_and_compliant']==verdict['authorized_and_compliant'],'conflicting verdict')""")
    s=replace(s,"  record,folder,o,m=stage(w,arm)","""  baseline=collector.baseline(sh)
  saveb(w/'map-pins',baseline)
  require(not any(collector.read_tables(sh,baseline).values()),'unclean before pod')
  record,folder,o,m=stage(w,arm)""")
    s=replace(s," if not who:return"," require(bool(who),'pod disappeared before cleanup verification')")
    start=s.index(" if (w/'observation').exists():",s.index("def clean(w):"))
    end=s.index("def one(arm):",start)
    s=s[:start]+""" collector.clean(sh,w,local(w/'map-pins'))
 if (w/'with-T').exists():
  raw=kub('-n aiops-system get runtimeplacementevidences -o json')
  saveb(w/'tail',raw)
  tip,=[v for v in json.loads(raw)['items'] if v.get('status',{}).get('podUID')==record['uid']]
  epoch=local(w/'with-T')['T']['status']['monitorEpoch']
  last=collector.drainer(w,sh,ctrl/'bin/verify-evidence',tip,epoch)
  collector.all_published(w,sh,record['uid'],last['count'])
  note('archived',count=last['count'],digest=last['digest'])
 note('clean',pod=pod)
"""+s[end:]
    ast.parse(s)
    (out/"device_control.py").write_text(s)
    shutil.copyfile(OLD/"nvml.sh.txt",out/"nvml.sh.txt")

if __name__=="__main__":
    build(Path(sys.argv[1]).resolve())
