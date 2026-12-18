"""Private replay of archived signatures. Supply paths to the unmodified ledgers and pinned verifier."""
import argparse,sys,hashlib,base64,json
from pathlib import Path
from datetime import datetime
def read(p):return json.loads(p.read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
def historical(ts):
    if type(ts)==int:return ts
    return int(datetime.fromisoformat(ts.replace('Z','+00:00')).timestamp())
def audit_run(root,exe):
    import reports
    result=[]
    for w in sorted(p.parent for p in root.glob('*/pod-record')):
        r=read(w/'pod-record')
        uid=r['uid']
        obs=read(w/'observation')
        assert uid==obs['UID']
        area=w/'archive'/uid
        data=sorted(area.glob('*.published.json'))
        assert len(data)==len(list(area.glob('*.prepared.json')))
        if not data:
            assert not (w/'decision').exists() and (w/'error').exists()
            result.append(dict(trial=w.name,reports=[]))
            continue
        pin=read(w/'pin')
        policy=read(w/'active')
        assert policy['metadata']['generation']==pin['leaf']['Generation']
        assert policy['spec']['binding']['podUID']==uid and policy['status']['appliedCgroupIDs']==[obs['Cgroup']]
        authority=read(w/'external')
        pub=base64.b64decode(read(w/'bundle')['TPM']['Public'],validate=True)
        assert '000b'+sha(pub)==authority['KeyName'] and pub[-68:-66]==pub[-34:-32]==b'\x00\x20'
        point=(b'\x04'+pub[-66:-34]+pub[-32:]).hex()
        items=[read(f) for f in data]
        reports.validate(items,uid,int(obs['Cgroup']),items[0]['status']['monitorEpoch'],authority['Binding'],len(items))
        rows=[]
        for seq,(f,item) in enumerate(zip(data,items),1):
            assert f.name==f'{seq:020d}.published.json'
            original=read(area/f'{seq:020d}.prepared.json')
            assert all(item[k]==original[k] for k in ('status','spec'))
            s=item['status']
            check=reports.verify(exe,f,w/'active',point,authority['Binding'],historical_time=historical(s['signature']['issuedAt']))
            live=area/f'{seq:020d}.verified'
            if live.exists():
                old=read(live)
                assert old['raw']==sha(f.read_bytes()) and old['valid']
                assert old['authorized_and_compliant']==check['authorized_and_compliant']
            rows.append(dict(sequence=seq,sha256=sha(f.read_bytes()),verified_live=live.exists(),valid=check['valid'],compliant=check['authorized_and_compliant'],conformance=s['conformance']))
        result.append(dict(trial=w.name,reports=rows))
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('ledger',type=Path)
    p.add_argument('verifier',type=Path)
    a=p.parse_args()
    print(json.dumps(audit_run(a.ledger,a.verifier),sort_keys=True,indent=2))
