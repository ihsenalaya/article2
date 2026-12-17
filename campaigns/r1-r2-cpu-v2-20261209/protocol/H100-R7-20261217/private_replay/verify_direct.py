"""Outside-guest verification of the signed Hopper SPDM exchange against a vendor root."""
from pathlib import Path
import datetime as dt, json, os, re, sys, subprocess, hashlib, time
def require(value, reason):
 if not value: raise ValueError(reason)
def utc(t):
 return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
STATE=Path(sys.argv[1]).resolve(strict=True)
d=STATE/'k1019'

import base64
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
from cryptography.exceptions import InvalidSignature
def parse(x):return dt.datetime.fromisoformat(x.replace('Z','+00:00'))
issued=json.loads((d/'gpu-direct-nonce.json').read_text())
received=(d/'gpu-direct-end').read_text()
age=(parse(received)-parse(issued['sent'])).total_seconds()
require(0<=age<=55,'capture')
n=bytes.fromhex(issued['nonce'])
e=json.loads((d/'gpu-direct.json').read_text())
b=base64.b64decode(e['attestationReport'],validate=True)
chain=base64.b64decode(e['attestationCertChain'],validate=True)
l=re.findall(b'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',chain,re.S)
require(len(l)==5 and l[0].strip()==(d/'leaf.pem').read_bytes().strip() and b'\n'.join(l[1:])+b'\n'==(d/'untrusted.pem').read_bytes(),'certificates')
trust=STATE/'ref-nvidia'
fingerprint=x509.load_pem_x509_certificate(trust.read_bytes()).fingerprint(hashes.SHA256()).hex()
require(fingerprint=='102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48','vendor root')
subprocess.run(['openssl','verify','-attime',str(int(parse(received).timestamp())),'-no-CApath','-no-CAstore','-CAfile',str(trust),'-untrusted',str(d/'untrusted.pem'),str(d/'leaf.pem')],capture_output=True,check=True)
pub=x509.load_pem_x509_certificate(l[0]).public_key()
require(pub.curve.name=='secp384r1' and b[:4]==bytes.fromhex('11e001ff') and len(n)==32 and b[4:36]==n,'SPDM challenge')
sig=utils.encode_dss_signature(int.from_bytes(b[-96:-48],'big'),int.from_bytes(b[-48:],'big'))
pub.verify(sig,b[:-96],ec.ECDSA(hashes.SHA384()))
for i in [4,100]:
 bad=bytearray(b[:-96]);bad[i]^=1
 try:pub.verify(sig,bytes(bad),ec.ECDSA(hashes.SHA384()))
 except InvalidSignature:continue
 raise RuntimeError('tamper accepted')
res=dict(issued=issued['sent'],received=received,seconds=age,bytes=len(b),root_sha256=fingerprint,report_sha256=hashlib.sha256(b).hexdigest(),chain_size=len(l),format="SPDM 1.1",signature="ECDSA P-384 SHA-384",signed_nonce=True,external_signature=True,mutations_rejected=2,independent_ocsp=False,independent_rim=False,pod_binding=False)
print(json.dumps(res,indent=2))
