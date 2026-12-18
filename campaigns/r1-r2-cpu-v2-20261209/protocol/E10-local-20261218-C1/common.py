"""Local CPU-only wire format. These objects are separate from submitted RuntimeGuard CRDs."""
import base64, hashlib, json, os, secrets, ssl, threading, time, urllib.request, http.client
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,ec,ed25519,rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
def check(ok,why):
    if not ok: raise ValueError(why)
def canon(obj):return json.dumps(obj,separators=(',',':'),sort_keys=True,allow_nan=False).encode()
def digest(obj):return hashlib.sha256(canon(obj)).hexdigest()
def b64(b):return base64.b64encode(b).decode()
def raw(s):return base64.b64decode(s,validate=True)
def pub(key):return b64(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
def load(s):return serialization.load_der_public_key(raw(s))
def nonce():return secrets.token_hex(32)
def stamp():return time.time_ns()
def mono():return time.monotonic_ns()
def pss():return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32)
def oaep(tag):return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=canon(tag))
def derive(d):
    return {'uid':d['identity']['uid'],'node':d['identity']['node'],'generation':d['generation'],
            'cgroup':d['identity']['cgroup'],'paths':d['paths'],'network_deny':[d['forbidden_port']],'mode':d['mode'],'decision':digest(d)}
def bound(session):
    fields='session challenge d_hash p_hash t_pub recipient variant purpose arm'.split()
    return digest({k:session[k] for k in fields})
def verify_ed(key,msg,sig):ed25519.Ed25519PublicKey.from_public_bytes(raw(key)).verify(raw(sig),canon(msg))
def sign_ec(k,msg):return b64(k.sign(canon(msg),ec.ECDSA(hashes.SHA256())))
def verify_ec(key,msg,sig):load(key).verify(raw(sig),canon(msg),ec.ECDSA(hashes.SHA256()))
def echo(obj):print(json.dumps(obj,sort_keys=True,separators=(',',':')),flush=True)
HERE=Path('/private')
ROLE=os.getenv('ROLE','local')
tls=None
def context(server=False):
    ctx=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH,cafile=str(HERE/'ca.crt'))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(HERE/'tls.crt',HERE/'tls.key')
    return ctx
connections=threading.local()
def rpc(host,path,obj=None):
    global tls
    if tls is None:tls=context()
    pool=connections.__dict__
    if host not in pool:pool[host]=http.client.HTTPSConnection(host,8443,timeout=25,context=tls)
    conn=pool[host]
    try:
        conn.request('POST','/'+path,body=canon(obj or {}),headers={'Content-Type':'application/json'})
        r=conn.getresponse()
        data=json.loads(r.read())
    except Exception:
        pool.pop(host).close()
        raise
    if r.status!=200:raise ValueError(data.get('error',host))
    return data
PATHS=['/dev/nvidia0','/dev/nvidiactl','/dev/nvidia-uvm']
FAMILIES={
 'session':['valid'],
 'binding':['uncertified','unapproved_boot','stale_gpu','cross_session','wrong_d','wrong_p','wrong_generation','wrong_uid','wrong_node','wrong_cgroup','unassigned_gpu','wrong_recipient','wrong_challenge','bad_signature','stale_sequence','wrong_lot'],
 'device':['gpu_allow','gpu_deny'],
 'network':['violation'],
 'revocation':['revoke'],
 'recreation':['recreate'],
 'quality':['incomplete','expired']}
EXPECTED={'valid':'grant','gpu_allow':'fixture_open','gpu_deny':'fixture_eperm','violation':'T.violation','revoke':'D.revoked',
 'uncertified':'fixture.certification','unapproved_boot':'fixture.pcr','stale_gpu':'fixture.freshness','cross_session':'fixture.session',
 'wrong_d':'T.d_hash','wrong_p':'T.p_hash','wrong_generation':'T.generation','wrong_uid':'T.uid','wrong_node':'T.node',
 'wrong_cgroup':'T.cgroup','unassigned_gpu':'fixture.assignment','wrong_recipient':'possession','wrong_challenge':'T.nonce',
 'bad_signature':'T.signature','stale_sequence':'T.sequence','wrong_lot':'T.lot','recreate':'pod.identity','incomplete':'T.incomplete','expired':'T.freshness'}
