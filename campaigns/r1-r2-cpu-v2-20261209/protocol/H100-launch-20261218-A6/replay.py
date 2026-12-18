"""Descriptive public checks of A6. This cannot verify third-party attestations."""
import sys,json,tempfile
from pathlib import Path
from datetime import datetime
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble
import guard6 as g
import replay_sources
RESULT=HERE.parents[1]/"experiments"/"HCPU"/HERE.name

def inventory(folder):
    expected={}
    for line in (folder/'SHA256SUMS').read_text().splitlines():
        sha,name=line.split('  ',1)
        p=folder/name
        g.need(name not in expected and p.resolve().is_relative_to(folder) and
               g.digest(p.read_bytes())==sha,'file drift '+name)
        expected[name]=sha
    g.need(set(expected)=={p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()
          and p.name!='SHA256SUMS' and '__pycache__' not in p.parts},'inventory drift')

def replay(e,rebuild):
    roi=e["events"]
    when=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
    g.need(e['schema']=='H0-A6/1' and e['profile']==g.PROFILE and e["attempts"]==[] and
           not e["h0_complete"] and not e["hardware_binding_verified"],"unsupported qualification")
    g.need([r['event'] for r in roi if r['event']!='power']==['reserved','start-request','ssh-ready',
           'tunnel','files','activation-inspect','closing','off'] and
           [when(r['at']) for r in roi]==sorted(when(r['at']) for r in roi),"lifecycle drift")
    off=roi[-1]
    g.need(off['state']==e['view']['status']=='PowerState/deallocated' and
        when(e['start'])<when(off['at'])<=when(e['view']['at'])<when(e['guard'])<when(e['cap']) and
        (when(e['cap'])-when(e['guard'])).total_seconds()>=900 and
        (when(e['cap'])-when(e['start'])).total_seconds()==2700 and
        abs((when(off['at'])-when(e['start'])).total_seconds()-off['seconds'])<=1 and
        abs(e['per_hour']*off['seconds']/3600-off['computeUSD'])<1e-4 and
        0<off['computeUSD']<=e['compute_cap']==5.24,"time or cost")
    pin=assemble.prepare(rebuild)
    g.need(e["hooks"]["stack"]==pin and e["mode"]=="enforce","pin")
    for f in ('stack-pin','guard6.py','h0profile.py','admit6.py','manage.py'):
        g.need(g.digest((rebuild/f).read_bytes())==e['staged_sha256'][f],"staged drift "+f)
    b=json.loads((RESULT.parent/assemble.A5.name/'build.json').read_bytes())
    ctr=e['hooks']['controllers']
    g.need(ctr['agent']['hash']==b['binary_sha256'] and
           ctr['agent']['restarts']==ctr['manager']['restarts']==0,"build")
    g.need(e['hooks']['rows']==dict(file_rules=0,net_rules=0,exec_rules=0,cgroup_configs=0)
        and e['hooks']['programs']==["lsm_connect","lsm_exec","lsm_file_open"],"pre-Pod state")
    img=e['cache']['image']
    g.need(g.IMAGE.endswith(img['manifest']) and img['layers']==40 and img['verified'] and
          all(e['cache'][k] for k in ('cc','v2','model_checked')) and
          all(e['platform'][k] for k in ('cc','secure_boot','vtpm_device','model_checked','image')),"platform")
    q=json.loads((RESULT/'source-check.json').read_bytes())
    g.need(q['source_sha256']==replay_sources.PINS and
        [(r['option'],r['sweeps'],r['flashinfer_attention']) for r in q['paths']]==
        [(None,1,0),(True,1,0),(False,0,0)],"archived source replay")
    return dict(H0="incomplete",pods=0,vllm_prompts=0,transformers_prompts=0,seconds=off['seconds'],
                power=e["view"]["status"],compute_usd=off["computeUSD"],stack=pin)

if __name__=="__main__":
    for folder in (HERE,RESULT):inventory(folder)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(replay(json.loads((RESULT/"events.json").read_bytes()),Path(tmp)/"build"),sort_keys=True))
