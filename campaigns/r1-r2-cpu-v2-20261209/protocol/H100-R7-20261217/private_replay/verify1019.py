"""Historical check using the recorded trusted HTTPS retrieval of the Azure attestation signing keys."""
from pathlib import Path
import datetime as dt, json, os, re, sys, subprocess, hashlib, time
def require(value, reason):
 if not value: raise ValueError(reason)
def utc(t):
 return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
STATE=Path(sys.argv[1]).resolve(strict=True)
d=STATE/'k1019'

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography import x509
import base64
issuer='https://sharedeus2.eus2.attest.azure.net'
def dec(q):return base64.urlsafe_b64decode(q+'===')
def payload(tok):
 h,b,s=tok.split('.')
 return json.loads(dec(h)),json.loads(dec(b)),(h+'.'+b).encode(),dec(s)
def epoch(s):return dt.datetime.fromisoformat(s.replace('Z','+00:00')).timestamp()
challenge=json.loads((d/'attest-challenge.json').read_text())
challenge_time=epoch(challenge['now'])
nonce=challenge['challenge']
transport=json.loads((d/'attest-transport.json').read_text())
for file in transport:
 require(file['exit']==0 and hashlib.sha256((d/('challenge-'+file['service']+'.out')).read_bytes()).hexdigest()==file['digest'],'file hash')
end=max(epoch(q['at']) for q in transport)
require(0<=end-challenge_time<=145,'session age')
cpu=json.loads((d/'challenge-cpu.out').read_text())
h,c,raw,sig=payload(cpu['token'])
require(h['alg']=='RS256' and c['iss']==issuer and h['jku']==issuer+'/certs','issuer')
k,=[k for k in json.loads((STATE/'k1019-maa-certs.json').read_text())['keys'] if k['kid']==h['kid'] and k['alg']=='RS256' and k['kty']=='RSA']
cert=x509.load_der_x509_certificate(base64.b64decode(k['x5c'][0]))
key=rsa.RSAPublicNumbers(int.from_bytes(dec(k['e']),'big'),int.from_bytes(dec(k['n']),'big')).public_key()
require(cert.public_key().public_numbers()==key.public_numbers(),'cert pin')
key.verify(sig,raw,padding.PKCS1v15(),hashes.SHA256())
tee=c['x-ms-isolation-tee']
require(cpu['passed'] is True and c['secureboot'] is True and c['x-ms-attestation-type']=='azurevm','CVM')
require(c['x-ms-azurevm-vmid'].lower()==(STATE/'expected-vmid').read_text().lower(),'VMID')
require(tee['x-ms-attestation-type']=='sevsnpvm' and tee['x-ms-compliance-status']=='azure-compliant-cvm' and tee['x-ms-sevsnpvm-is-debuggable'] is False,'SNP')
require(challenge_time-3<=c['iat']<=end+3 and c['nbf']<=end+3 and c['exp']>end,'issuance')
require(base64.b64decode(c['x-ms-unverified']['client-payload']['nonce']).decode()==nonce,'echo only')
gpus=[payload(tok) for tok in re.findall(r'eyJ[\w-]+\.[\w-]+\.[\w-]+',(d/'challenge-gpu.out').read_text())]
require(len(gpus)==2 and all(g[0]['alg']=='HS256' and g[1]['iss']=='LOCAL_GPU_VERIFIER' and g[1]['eat_nonce']==nonce for g in gpus),'local gpu')
require(gpus[0][1]['x-nvidia-overall-att-result'] is True,'local result')
checks={q:gpus[1][1]['x-nvidia-gpu-'+q] for q in ['attestation-report-nonce-match','attestation-report-signature-verified','attestation-report-cert-chain-validated','driver-rim-cert-validated','vbios-rim-cert-validated']}
require(all(v in (True,'True','true') for v in checks.values()),'local reported claim')
proof=dict(issued=utc(c['iat']),expires=utc(c['exp']),checked_at_capture=True,issuer=issuer,signature='RS256',key_id_sha256=hashlib.sha256(h['kid'].encode()).hexdigest(),signature_verified_from_outside=True,vm_id_match=True,secureboot=True,cpu=tee['x-ms-attestation-type'],status=tee['x-ms-compliance-status'],pcr_indices=c['x-ms-azurevm-attested-pcrs'],echo_only='x-ms-unverified.client-payload',nvidia_local_reports=checks,nvidia_local_token='HS256',independent_gpu_verified=False,hardware_to_pod_binding=False,allow_inference=False)
print(json.dumps(proof,indent=2))
