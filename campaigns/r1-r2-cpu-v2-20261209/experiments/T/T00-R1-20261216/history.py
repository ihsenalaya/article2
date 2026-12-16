"""Re-read both archived C3 verdicts and confirm the historical signer. No C3 rerun."""
import json,sys,hashlib
from pathlib import Path
from oracle import valid,sha
here=Path(__file__).resolve().parent
protocol=here.parents[2]/'protocol'/here.name
repo=here.parents[4]
def report():
    result={}
    for mode in ('disabled','enabled'):
        f=repo/'artifacts/experiments/revocation/verifier-output'/f'c3-stale-authcurrency-{mode}.json'
        row=json.loads(f.read_bytes())
        checks={v['name']:v for v in row['checks']}
        bad=[k for k,v in checks.items() if not v['passed']]
        assert checks['signature']['passed'] and bad==([] if mode=='disabled' else ['authorization-currency'])
        if mode=='enabled':assert 'ageSeconds=101 maxSeconds=15' in checks['authorization-currency']['message']
        else:assert 'authorization-currency' not in checks
        assert row['valid']==row['authorized_and_compliant']==(mode=='disabled')
        result[mode]=dict(sha256=sha(f.read_bytes()),accepted=row['valid'] and row['authorized_and_compliant'],failed=bad)
    v=repo/'operator/cmd/verify-evidence/main.go'
    result['verifier_code']=sha(v.read_bytes())
    retired=(protocol/'retired.hex').read_text().strip()
    result['archive']=[]
    for entry in sorted((protocol/'checks').glob('historical-*.json')):
        specimen=json.loads(entry.read_bytes())
        assert valid(specimen['object'],retired)
        result['archive'].append(dict(file=specimen['file'],index=specimen['index'],sha256=sha(entry.read_bytes())))
    assert len(result['archive'])==3
    return result
if __name__=='__main__':print(json.dumps(report(),indent=2))
