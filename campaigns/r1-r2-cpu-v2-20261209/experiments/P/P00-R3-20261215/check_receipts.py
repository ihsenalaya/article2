"""Public consistency check only. Direct verification requires verify_private.py."""
import csv,hashlib,json
from pathlib import Path
here=Path(__file__).resolve().parent
pin=bytes.fromhex(json.loads((here/'scheduler.json').read_bytes())['public_hex'])
with (here/'decision-checks.csv').open() as f:
    rows=list(csv.DictReader(f))
assert [r['slot'] for r in rows]==['check-01','check-02']+[f'P-{i:03d}' for i in range(1,41)]
assert len({r['archive_sha256'] for r in rows})==len({r['token_sha256'] for r in rows})==42
for r in rows:
    d=here/('records' if r['slot'].startswith('P-') else 'calibration')/r['slot']
    issuer=json.loads((d/'issuer.json').read_bytes())
    assert hashlib.sha256(pin).hexdigest()==issuer['signer_sha256']
    assert issuer['verified'] and r['Ed25519']=='verified'
    for k in ['archive_sha256','token_sha256']:assert r[k]==issuer[k]
    assert r['decision_hash']==json.loads((d/'P-before.json').read_bytes())['spec']['derivation']['decisionHash']
print('42 decision receipts consistent. Private signatures require the protected archive.')
