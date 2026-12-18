"""Generate one isolated H0 controller tree. No API, allocation or publication."""
import ast,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROTO=HERE.parent
A5=PROTO/"H100-launch-20261218-A5"
sys.path.insert(0,str(HERE))
import guard6 as g
R3="H100-R3-20261217"
R4="H100-R4-20261217"
R5="H100-R5-20261217"
def copy(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.suffix=='.py':ast.parse(raw)
    with path.open('xb') as f:f.write(raw)
def once(text,old,new):
    g.need(text.count(old)==1,"upstream drift "+old[:42])
    return text.replace(old,new)
def pinned(folder,filename):
    f=folder/filename
    expected=[s.split("  ",1)[0] for s in (folder/'SHA256SUMS').read_text().splitlines() if s.endswith("  "+filename)]
    g.need(expected==[g.digest(f.read_bytes())],"A5 input changed "+filename)
    return f.read_text()
def prepare(out):
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    base=out/'verified'
    for folder,names in {R3:('h0.py','inputs.json','stack.json','tokens.json','model_adapter.py'),
                         R4:('audit.py','device_controls.py'),R5:('preflight.py','continuity.py')}.items():
        for name in names:
            src=(HERE if name=='stack.json' else PROTO/folder)/name
            raw=src.read_bytes()
            if name=='stack.json':
                g.need(g.digest(raw)=='b4a347f238270305c1581c7b11b4bf730e53b054a0e0aa8bc48c22b302306ea4','image or package drift')
            if name=='h0.py':
                g.need(g.digest(raw)=='3414ac803cdd2ffc260798f3d897955bbe9bffa2698df04a817cf9903b51457b','benchmark drift')
                raw=once(raw.decode(),'OPTIONS = dict(dtype=', 'OPTIONS = dict(enable_flashinfer_autotune=False, dtype=').encode()
            if name=='preflight.py':
                g.need(g.digest(raw)=='8f3fe149ca5e372f4f0641c865f514b7c03280e66879de4dd4ba9f6d69ca421b','preflight drift')
                text=once(raw.decode(),'    body=receipt["body"]','''    require(action in ("H0-transformers","H0-vllm"),"not an E10 release")
    require(expected["profile"]=="H0-A6-native-no-autotune" and expected["stack_pin"]==manifest()
            and h0.OPTIONS.get("enable_flashinfer_autotune") is False,"profile drift")
    body=receipt["body"]''')
                raw=once(text,'    require(os.environ.get("RG_AUTHORIZED_PHASE")','''    require(os.environ["RG_H0_PROFILE"]==expected["profile"] and
            os.environ["RG_H0_STACK_SHA256"]==expected["stack_pin"],"runtime pin drift")
    require(os.environ.get("RG_AUTHORIZED_PHASE")''').encode()
            copy(base/folder/name,raw)
    hashes={p.name:g.digest(p.read_bytes()) for p in base.glob('*/*') if p.name!='continuity.py'}
    pin=g.digest(g.manifest_bytes(hashes))
    g.verify_stack(base,pin)
    copy(out/'stack-pin',pin.encode())
    copy(out/'guard6.py',(HERE/'guard6.py').read_bytes())
    # Sign the same runtime profile for both engines and withhold the unnecessary JIT tools.
    body=pinned(A5,'profile.py')
    body=once(body,'    aux=sorted(set(aux)|set(OBSERVED_TOOLS))',
              '    aux=sorted((set(aux)|set(OBSERVED_TOOLS))-set(DISABLED))')
    body+='\nDISABLED='+repr(tuple(sorted(p for p in g.BLOCKED_EXE)))+'\n'
    body=once(body,'(set(aux)|set(OBSERVED_TOOLS))-set(DISABLED)',
              '{x for x in set(aux)|set(OBSERVED_TOOLS) if PurePosixPath(x).name not in DISABLED}')
    copy(out/'h0profile.py',body.encode())
    for name in ('handler.py','entry_state.py','hostcheck.py','session.sh','cache5.py','sample.py','prepare_env.sh','manage.py'):
        body=pinned(A5,name).replace('/act5','/act6').replace('rg-a5-restore','rg-a6-restore')
        if name in ('handler.py','hostcheck.py','session.sh'):
            body=body.replace('handler.py','handler6.py').replace('entry_state.py','entry_state6.py')
        if name=='prepare_env.sh':
            body=once(body,'python3 -IB verify_cache.py >verified-image',"""case "$1" in
 image) python3 -IB verify_cache.py >verified-image; exit 0 ;;
 model) test -s verified-image ;;
 *) exit 2 ;;
esac""")
        if name=='manage.py':
            body=once(body," raw=sh('cd '+path+'; /bin/bash prepare_env.sh',timeout=205,label='cache-test')",""" sh('cd '+path+'; /bin/bash prepare_env.sh image',timeout=208,label='image-test')
 progress()
 raw=sh('cd '+path+'; /bin/bash prepare_env.sh model',timeout=208,label='cache-test')""")
        if name=='sample.py':
            body='import guard6 as g\n'+body
            body=once(body,'        for dst,source in [',"""        pin=q['pin']
        need(pin==(F/'stack-pin').read_text())
        g.env_check(cfg['process']['env'],pin)
        g.verify_stack(F/'verified',pin)
        g.verify_stack(pid/'root/opt/rg-verified',pin)
        for dst,source in [""")
            body=once(body,'            if phase=="running":',"""            need('rw' not in x['options'])
            if dst=='/opt/rg-verified':
                need(not any(m['destination'].startswith(dst+'/') for m in cfg['mounts']))
            if phase=="running" or dst=='/opt/rg-verified':""")
        outname={'handler.py':'handler6.py','entry_state.py':'entry_state6.py'}.get(name,name)
        copy(out/outname,body.encode())
    launch=pinned(A5,'admit-13.py').replace("prefix='rg-a5-'","prefix='rg-a6-'")
    launch=once(launch,'from device_batch import *','from device_batch import *\nimport guard6 as g\nfrom pathlib import Path\nSTACK=(Path(__file__).resolve().parent/"stack-pin").read_text()')
    launch=launch.replace("['entry_state.py']","['entry_state6.py']")
    launch=once(launch,"q=dict(record,phase=phase","q=dict(record,pin=STACK,phase=phase")
    launch=once(launch," rules['gpu_access_request']"," g.rule_check(rules)\n rules['gpu_access_request']")
    launch=once(launch," saveb(w/'manifest',app)",""" ctr['env'] += [dict(name=k,value=v) for k,v in g.env(STACK).items()]
 g.pod_check(pod,STACK)
 g.verify_stack(Path(__file__).resolve().parent/'verified',STACK)
 require(au.gate.manifest()==STACK,'controller stack')
 saveb(w/'manifest',app)""")
    launch=once(launch," saveb(w/'pod-record',record)"," saveb(w/'pod-record',record)\n g.pod_check(created['spec'],STACK)")
    launch=once(launch," alloc=sha(wire(m))",""" live=json.loads(kub('-n rg-h0 get pod '+name+' -o json'))
 require(live['metadata']['uid']==uid,'UID drift')
 g.pod_check(live['spec'],STACK)
 saveb(w/'held-pod',live)
 alloc=sha(wire(m))""")
    launch=once(launch,' ctx=dict(session=session,',' ctx=dict(profile=g.PROFILE,stack_pin=STACK,session=session,')
    launch=once(launch,'int(now+120)',"int(now+(420 if engine=='vllm' else 120))")
    launch=once(launch,'valid()>400+120 and local(d/\'switch-deadline\')-time.time()>200+120',
                "valid()>400+(420 if engine=='vllm' else 120) and local(d/'switch-deadline')-time.time()>200+(420 if engine=='vllm' else 120)")
    launch=once(launch," logs=kub('-n rg-h0 logs '+pod+' --tail=80',check=False)"," logs=kub('-n rg-h0 logs '+pod,check=False)")
    launch=once(launch,"  journal(w,'log',logs)","  journal(w,'log',logs)\n  g.check_output(engine,logs)")
    launch=once(launch,"   actual=json.loads(result)","""   actual=json.loads(result)
   saveb(w/'backend-markers',g.check_output(engine,logs,complete=True))
   g.validate_result(engine,actual,au.gate.h0)""")
    launch=once(launch," if engine=='transformers':write('reference.json',local(w/'result'))",""" g.check_output(engine,(w/'logs').read_bytes(),complete=True)
 final=local(w/'tail')['items']
 uid=local(w/'pod-record')['uid']
 tip,=[q for q in final if q.get('status',{}).get('podUID')==uid]
 verify_tail(w,tip)
 if engine=='transformers':write('reference.json',local(w/'result'))""")
    launch=once(launch,'def one_model(engine):',FINAL_CHECK+'\ndef one_model(engine):')
    copy(out/'admit6.py',launch.encode())
    return pin
FINAL_CHECK="""def verify_tail(w,tip):
 from datetime import datetime
 import base64
 uid=local(w/'pod-record')['uid']
 root=w/'archive'/uid
 data=sorted(root.glob('*.published.json'))
 require(len(data)==len(list(root.glob('*.prepared.json')))==tip['status']['evidenceSequence']>0,'missing T')
 items=[local(p) for p in data]
 require(all(items[-1][k]==tip[k] for k in ('spec','status')),'tip drift')
 authority=local(w/'external')
 pub=base64.b64decode(local(w/'bundle')['TPM']['Public'],validate=True)
 require('000b'+sha(pub)==authority['KeyName'] and pub[-68:-66]==pub[-34:-32]==bytes([0,32]),'TPM point')
 point=(bytes([4])+pub[-66:-34]+pub[-32:]).hex()
 reports.validate(items,uid,int(local(w/'observation')['Cgroup']),items[0]['status']['monitorEpoch'],authority['Binding'],len(items))
 rows=[]
 for seq,(f,item) in enumerate(zip(data,items),1):
  require(f.name=='%020d.published.json'%seq,'T gap')
  original=local(root/('%020d.prepared.json'%seq))
  require(all(item[k]==original[k] for k in ('status','spec')),'publication drift')
  status=item['status']
  ts=status['signature']['issuedAt']
  stamp=ts if type(ts)==int else int(datetime.fromisoformat(ts.replace('Z','+00:00')).timestamp())
  check=reports.verify(ctrl/'bin/verify-evidence',f,w/'active',point,authority['Binding'],historical_time=stamp)
  live=root/('%020d.verified'%seq)
  if live.exists():
   old=local(live)
   require(old['raw']==sha(f.read_bytes()) and old['valid'] is True and
           old['authorized_and_compliant']==check['authorized_and_compliant'],'live disagreement')
  rows.append(dict(sequence=seq,sha256=sha(f.read_bytes()),verified_live=live.exists(),valid=check['valid'],
       compliant=check['authorized_and_compliant'],conformance=status['conformance'],authorization=status['authorizationState']))
 saveb(w/'end-to-end',rows)
 require(any(row['verified_live'] for row in rows),'missing live T')
 g.close_reports(rows)
"""
if __name__=="__main__":
    print(prepare(Path(sys.argv[1])))
