"""Local diagnostics using a copy of one earlier authentic report. Exclude from T."""
import copy,json,sys,subprocess,tempfile
from pathlib import Path
from oracle import *
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from retired import retired
d=Path(__file__).resolve().parent.parent.parent/'P/P00-R3-20261215/records/P-001'
obj=json.loads((d/'T-before.json').read_bytes())
pub=(d/'public.hex').read_text().strip()
assert valid(obj,pub)
now=sec(obj['status']['signature']['issuedAt'])
other=Ed25519PrivateKey.generate()
old,legacy=retired()
assert legacy==(d.parents[4]/'protocol/T00-R1-20261216/retired.hex').read_text().strip()
with tempfile.TemporaryDirectory() as work:
    for case in ('valid','other','retired','counter','stale'):
        t=copy.deepcopy(obj)
        if case in ('other','retired'):
            key=old if case=='retired' else other
            t['status']['signature']['signature']=key.sign(payload(t)).hex()
            assert valid(t,key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex())
        if case=='counter':t['status']['behavior']['connectAllowed']+=1
        path=Path(work)/'T.json'
        path.write_text(json.dumps(t))
        r=subprocess.run([sys.argv[1],'--max-age','45s','--max-authorization-age','15s','--evidence-file',path,'--policy-file',d/'P-before.json','--public-key-hex',pub,'--now-unix',str(now+(60 if case=='stale' else 0))],capture_output=True)
        v=json.loads(r.stdout)
        failed={c['name']:c['message'] for c in v['checks'] if not c['passed']}
        if case=='valid':assert not failed and v['valid'] and v['authorized_and_compliant']
        elif case=='stale':assert {'freshness-max-age','monitor-heartbeat-fresh'}<=failed.keys()
        else:
            assert list(failed)==['signature'] and not v['valid'] and not valid(t,pub)
            assert failed['signature'].startswith('payload digest mismatch' if case=='counter' else 'signature invalid')
        print(case,'OK',sorted(failed))
