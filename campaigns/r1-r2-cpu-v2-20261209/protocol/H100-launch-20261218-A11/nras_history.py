"""Independent offline NRAS replay against the archived issuer keys and receipt times.
This checks signed tokens, not the current physical state. No network or raw token output.
"""
import json,sys,tempfile,hashlib,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'H100-R7-20261217/nras'))
import project
from project import strict,sha,need

def check(d):
    read=lambda p:strict(p.read_bytes())
    summary=[]
    seen=set()
    for path in sorted(d.glob('*/pod-record')):
        w=path.parent
        inputs=[w,*sorted(w.glob('reattest-*'))]
        if (w/'postflight').is_dir():inputs.append(w/'postflight')
        for s in inputs:
            n=s/'nras'
            with tempfile.TemporaryDirectory() as work:
                tmp=Path(work)
                for name in ('response.json','jwks.json','timing.json'):
                    shutil.copyfile(n/name,tmp/name)
                result=project.project(tmp,d/'identity/local',s/'record',s/'raw-hash')
                fix=read(tmp/'fixture.json')
                need(fix==read(n/'fixture.json'))
            need(result['signatures_valid_at_receipt'] and result['local_identity_and_versions_match']
                 and result['verdict'] and result['token_count']==2)
            verdict=read(s/'external')
            ctx=read(s/'verifier')['Session']
            mapping=read(w/'mapping')
            record,=read(s/'record')
            proof=read(s/'bundle')
            expected=read(s/'expected')
            need(expected['Mapping']==mapping and expected['Verifier']==read(s/'verifier'))
            need(fix['Overall']==proof['OverallToken'] and fix['Device']==proof['DeviceToken'])
            need(fix['Nonce']==verdict['Challenge']==record['nonce'] and fix['Nonce'] not in seen)
            need(mapping['UEID']==fix['UEID'] and mapping['GPU']==ctx['GPU'])
            need(verdict['KeyName']==ctx['KeyName']==read(w/'external')['KeyName'])
            need(verdict['Evidence']==sha((s/'bundle').read_bytes()) and not verdict['may_release'])
            need(verdict['Assignment']==sha((w/'mapping').read_bytes())==ctx['Assignment'])
            need(sha(b'{"Domain":"RuntimeGuard/session/v1","Session":'+json.dumps(
                ctx,separators=(',',':'),ensure_ascii=False).encode()+b'}')==fix['Nonce'])
            seen.add(fix['Nonce'])
            summary.append(dict(id=w.name,phase='initial' if s==w else 'postflight' if s.name=='postflight' else 'renewal',
                   challenge_sha256=sha(fix['Nonce'].encode()),evidence=verdict['Evidence'],
                   checked_signatures=result['token_count'],response_sha256=result['response_sha256'],
                   record_sha256=sha((s/'record').read_bytes()),signer_spki_sha256=result['signer_spki_sha256'],
                   timing_sha256=sha((n/'timing.json').read_bytes())))
    need(len(seen)==len(summary) and len(summary)>0)
    return dict(records=summary,total_signatures=sum(x['checked_signatures'] for x in summary),
                live_device_rechecked=False,key_release=False)

if __name__=='__main__':
    print(json.dumps(check(Path(sys.argv[1])),indent=2,sort_keys=True))
