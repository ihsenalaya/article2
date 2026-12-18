"""Descriptive public replay. Never delegate a key release to a replay."""
from pathlib import Path
import tempfile
import sys
import json
from datetime import datetime
HERE=Path(__file__).resolve().parent
RESULT=HERE.parents[1]/"experiments"/"HCPU"/HERE.name
sys.path.insert(0,str(HERE))
import assemble7
import guard6 as g
from replay import inventory

def check_release(q):
    at=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
    off=q['off']
    g.need(q['independent']['status']==off['state']=='PowerState/deallocated' and
           at(q['created'])<at(off['at'])<=at(q['independent']['at'])<=at(q['cap']),"release")
    g.need((at(q['cap'])-at(q['created'])).total_seconds()==2700 and
           (at(q['cap'])-at(q['guard'])).total_seconds()>=900 and
           abs((at(off['at'])-at(q['created'])).total_seconds()-off['seconds'])<=1 and
           abs(off['computeUSD']-6.98*off['seconds']/3600)<1e-4 and off['computeUSD']<=5.24,"budget")

def check_reports(rows):
    reports=[]
    for row in rows:
        signed=row["signatures"]
        if signed is not None:
            g.need(signed==dict(hardware_verified=False,may_release=False,signatures_consistent=True),"bundle scope")
        for i,r in enumerate(row['reports'],1):
            g.need(r["sequence"]==i and g.SHA.fullmatch(r["sha256"]) and r["valid"] is True and
                   r["compliant"]==(r["conformance"]=="conform" and r["authorization"]=="authorized"),"T summary")
            reports.append(r)
        if row["controller_verified"]:
            rejected=False
            try:g.close_reports(row["reports"])
            except ValueError as exc:
                g.need(str(exc)=="loss of authorization during execution","unexpected rejection")
                rejected=True
            g.need(rejected==(row["command_status"]!=0),"controller disposition")
        if row["binding"] is not None:
            b=row["binding"]
            g.need(b["assignment"]==row["commitments"]["mapping"] and b["observed_consistency"] and
                b["proof_count"]==1+row["independent_reattestations"] and
                b["hardware_verified"] is False and b["may_release"] is False,"private cross-check scope")
        g.need(row['cleanup'] and {'removed-00.json','removed-01.json'}<=set(row["commitments"]),"cleanup")
    g.need(len({r['sha256'] for r in reports})==len(reports),"duplicate T")
    return reports

def replay(q,root):
    check_release(q)
    build=assemble7.build(root)
    g.need(all(q['frozen'][n]==sha for n,sha in build.items()),"frozen code")
    g.need(q['schema']=="H0-A7/1" and q['profile']==g.PROFILE,"profile")
    g.need(all(q['cache'][f] is True for f in ('secure_boot','cc','v2','model_checked')) and
           q['cache']['image']['verified'] and g.IMAGE.endswith(q['cache']['image']['manifest']),"cache")
    rows=q["rows"]
    for k in ('id','workload_uid_sha256','leaf','container_sha256'):
        g.need(len({r[k] for r in rows})==len(rows),"duplicate "+k)
    g.need(len({r['gpu_sha256'] for r in rows})==1,"device drift")
    reports=check_reports(rows)
    names=[r["engine"] for r in rows]
    order=['grant','withhold','transformers','vllm']
    g.need(names==order[:len(names)],'unexpected ordering')
    for r,e in zip(rows[:2],[0,1]):
        g.need(r['result']==dict(mode=1,decision=e,errno=e,matched=True,valid=True,authorized_and_compliant=e==0),
               'device result')
    sys.path.insert(0,str(root/'verified'/'H100-R3-20261217'))
    import h0
    prompts={'transformers':0,'vllm':0}
    for r in rows[2:]:
        g.need(r['controller_sha256']==build["admit6.py"] and r['profile_sha256']==build["h0profile.py"],"controller")
        if r['result'] is not None:
            g.validate_result(r['engine'],r['result'],h0)
            prompts[r['engine']]=len(r['result']['labels'])
        if r['command_status']==0:
            g.need(r['result'] is not None and r['controller_verified'] and r['reports'] and not r['denied'] and
                   r['signatures'] and r['lifecycle']==[dict(state='created',pid=r['pid'],at=r['lifecycle'][0]['at'])],
                   "protected model")
            if r['engine']=='vllm':
                g.need(r['markers']==dict(backend=True,version=True,skipped=True,cc_copy=True),"backend")
    if q["exit"]!=0:
        g.need(names==order[:3] and q["stages"]=={k:int(k=="transformers") for k in (
            "opened","identify","cache","grant","withhold","switch","transformers","restore","closed")}
            and q["restored"] and q["comparison"] is None,"recorded hold")
        g.need(q["restored"]<q["off"]["at"] and [len(r['reports']) for r in rows]==[4,5,25],"report coverage")
        terminal=rows[2]["reports"]
        g.need([r["authorization"] for r in terminal]==["authorized"]*23+["revoked"]*2
          and all(r["conformance"]=="conform" for r in terminal)
          and all((r["sequence"]<=20)==r["verified_live"] for r in terminal)
          and not rows[2]["denied"] and sum(r["verified_live"] for r in reports)==29,"report suffix")
        g.need(prompts=={"transformers":4,"vllm":0},"H0 incomplete")
    if q['exit']==0:
        g.need(names==order and q['stages']=={stage:0 for stage in (
            'opened','identify','cache','grant','withhold','switch','transformers','vllm','restore','closed')}
            and q['restored'] and q['comparison']==h0.compare(rows[2]['result'],rows[3]['result']),"coverage")
    return dict(pods=len(rows),prompts=prompts,reports=len(reports),live=sum(r['verified_live'] for r in reports),
                sequence_exit=q['exit'],compute_usd=q['off']['computeUSD'],power=q['independent']['status'],
                hardware_binding_verified_by_replay=False)

if __name__=="__main__":
    for folder in (HERE,RESULT):inventory(folder)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(replay(json.loads((RESULT/'events.json').read_bytes()),Path(tmp)/'out'),sort_keys=True))
