"""Bound the space occupied by expired, closed F4 lab fixtures only."""
import gzip, json, os, re, time
from pathlib import Path
from replay import get, digest, check
from replay_decisions import inspect

CM='-n aiops-system configmap runtime-guard-decision-ledger'
MAX=1048576
def size(data):
    return sum(len(v.encode()) for v in data.values())

def eligible(key,row,proof,now,live):
    identity=row.get('decisionID','')
    ns=row.get('sourceNamespace')
    name=row.get('sourceName')
    return bool(ns not in live and re.fullmatch(r'run-rgs-f4-[a-f0-9]{12}',ns or '') and
                identity==ns+'/'+str(name) and key=='decision.'+digest(identity.encode()) and
                identity in proof and proof[identity]['expires']+60<now and
                (row.get('decisionEpoch'),row.get('decisionVersion'),row.get('decisionNonce'))
                  in proof[identity]['versions'])

def candidates(pub,private,live,now,data):
    proof={}
    pending=set(data)
    for release in sorted((pub/'sessions').glob('*/attempts/*/release.json')):
        r=get(release)
        if not r['verified_absent'] or r['utc']+1800+60>=now or r['namespace'] in live:continue
        d=release.parent
        slot=get(d/'slot.json')
        check(slot['namespace']==r['namespace'] and slot['attempt']==d.name,'release mismatch')
        if not any('decision.'+digest((slot['namespace']+'/'+n).encode()) in pending for n in slot['names']):continue
        def register(p):
            x=proof.setdefault(p['decision_id'],dict(expires=0,versions=set()))
            x['expires']=max(x['expires'],p['expires_at'])
            x['versions'].add((p['decision_epoch'],p['decision_version'],p['decision_nonce']))
        inspect(d,private.parent/d.parent.parent.name,register)
    return {k:v for k,v in data.items() if eligible(k,json.loads(v),proof,now,live)}

def journal(out,**kw):
    with (out/'ledger-size.jsonl').open('ab') as stream:
        stream.write(json.dumps(dict(utc=time.time(),**kw),sort_keys=True).encode()+b'\n')

def prepare(pub,private,out,slot,count):
    from transport import kub,ssh,CP,PILOT,A,B
    def read():
        obj=json.loads(kub('get '+CM+' -ojson'))
        check(not obj.get('binaryData') and obj['metadata']['namespace']=='aiops-system'
              and obj['metadata']['name']=='runtime-guard-decision-ledger','unexpected ledger')
        return obj['metadata'],obj['data']
    m,rows=read()
    before=size(rows)
    # Reserve headroom for this deployment. Leave the live ledger intact
    # until at least 85% occupied or within 450 bytes per new identity.
    if before>min(int(MAX*.85), MAX-450*count):
        roles=get(private/'lease.json')['roles']
        now=min([int(time.time())]+[int(ssh(h,'date -u +%s')) for h in roles])
        live={x['metadata']['name'] for x in json.loads(kub('get namespaces -ojson'))['items']}
        retired=candidates(pub,private,live,now,rows)
        # Allow the preceding LEGACY collector to identify its own closed, expired,
        # cryptographically matched records. Never touch another project's state.
        if len(retired)<count:
            import subprocess,sys
            code="""import json,sys,retire
from pathlib import Path
q=json.load(sys.stdin)
d=retire.candidates(Path(q['pub']),Path(q['priv'])/'session',set(q['live']),q['now'],q['rows'])
print(json.dumps(list(d)))"""
            args=dict(pub=os.environ['F4_LEGACY_PUB'],priv=os.environ['F4_LEGACY_HOME'],live=sorted(live),now=now,rows=rows)
            ids=json.loads(subprocess.check_output([sys.executable,'-B','-c',code],cwd=args['pub'],input=json.dumps(args).encode()))
            for k in ids:
                check(re.fullmatch('decision[.][0-9a-f]{64}',k) and re.fullmatch('run-rgs-lg-[0-9a-f]{12}',json.loads(rows[k])['sourceNamespace']),'scope')
                retired[k]=rows[k]
        if retired:
            # F4-only record backup. The scheduler token never appears in this ConfigMap.
            raw=json.dumps(retired,sort_keys=True,separators=(',',':')).encode()
            archive=private/('expired-'+m['resourceVersion']+'.json.gz')
            with archive.open('xb') as f:
                f.write(gzip.compress(raw))
                f.flush()
                os.fsync(f.fileno())
            check(json.loads(gzip.decompress(archive.read_bytes()))==retired,'retirement backup')
            preserved={k:v for k,v in rows.items() if k not in retired}
            patch=[dict(op='test',path='/metadata/'+k,value=m[k]) for k in ('uid','resourceVersion')]
            patch.extend(dict(op='remove',path='/data/'+k) for k in retired)
            kub('patch '+CM+' --type=json --patch-file=/dev/stdin',body=json.dumps(patch).encode())
            after,rows=read()
            check(after['uid']==m['uid'] and preserved==rows,'unexpected retained data')
            journal(out,slot=slot,op='retire',before_bytes=before,after_bytes=size(rows),removed=len(retired),
                    archived_sha256=digest(raw),retained=len(rows),verified_retained=True,
                    before_rv=m['resourceVersion'],after_rv=after['resourceVersion'],
                    retired_namespaces=sorted({json.loads(v)['sourceNamespace'] for v in retired.values()}))
    journal(out,slot=slot,op='admit',before_bytes=size(rows),keys=len(rows),requested=count)
    check(size(rows)+count*430<=MAX,'not enough space for new decisions')
