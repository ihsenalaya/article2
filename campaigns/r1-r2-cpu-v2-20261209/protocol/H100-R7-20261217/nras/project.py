"""Make a private replay fixture and a limited public projection. Never print a token."""
import json,base64,hashlib,sys,os
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

def need(ok):
    if not ok: raise ValueError("inconsistent evidence")
def strict(b):
    def pairs(xs):
        need(len(dict(xs))==len(xs))
        return dict(xs)
    return json.loads(b,object_pairs_hook=pairs)
def dec(s):
    v=base64.b64decode(s+'='*(-len(s)%4),altchars=b'-_',validate=True)
    need(base64.urlsafe_b64encode(v).decode().rstrip('=')==s)
    return v
def sha(data):
    return hashlib.sha256(data).hexdigest()

def project(dest,local,request,report_summary):
    raw=(dest/'response.json').read_bytes()
    response=strict(raw)
    need(response['result_code']==0)
    times=strict((dest/'timing.json').read_bytes())
    need(times["exit"]==0 and 0<=times["received"]-times["sent"]<=60)
    req,=strict(request.read_bytes())
    source=strict(report_summary.read_bytes())
    report=base64.b64decode(req["evidence"],validate=True)
    need(sha(report)==source["report_sha256"] and req['nonce']==report[4:36].hex())
    old,=strict(local.read_bytes())['claims']
    need(old['hwmodel']=='GH100 A01 GSP BROM' and old['measres']=='success')
    first,rest=response['detached_eat']
    need(first[0]=='JWT' and set(rest)=={'GPU-0'})
    top,device=first[1],rest['GPU-0']
    jwks=strict((dest/'jwks.json').read_bytes())['keys']
    def verify(t):
        a,b,c=t.split('.')
        h=strict(dec(a))
        need(set(h)=={'kid','alg'} and h['alg']=='ES384')
        j,=[k for k in jwks if k['kid']==h['kid']]
        need(j['kty']=='EC' and j['crv']=='P-384' and j.get('alg','ES384')=='ES384' and j.get('use','sig')=='sig')
        x,y=[int.from_bytes(dec(j[k]),'big') for k in ('x','y')]
        key=ec.EllipticCurvePublicNumbers(x,y,ec.SECP384R1()).public_key()
        sig=dec(c)
        need(len(sig)==96)
        key.verify(utils.encode_dss_signature(int.from_bytes(sig[:48],'big'),int.from_bytes(sig[48:],'big')),
                   (a+'.'+b).encode(),ec.ECDSA(hashes.SHA384()))
        claims=strict(dec(b))
        need(claims["eat_nonce"]==req["nonce"] and claims["iss"]=="https://nras.attestation.nvidia.com")
        need(times["sent"]-2<=claims['iat']<=times['received']<claims['exp'] and claims['nbf']<=times['received'])
        return claims,h['kid'],key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    a,kid,key=verify(top)
    b,did,dkey=verify(device)
    need(kid==did and key==dkey and a['x-nvidia-ver']==b['x-nvidia-gpu-claims-version']=='4.0')
    need(a['submods']=={"GPU-0":["DIGEST",["SHA-256",sha(device.encode())]]} and a['x-nvidia-overall-att-result'] is True)
    for k in ("ueid","x-nvidia-gpu-driver-version","x-nvidia-gpu-vbios-version"):
        need(old[k] and old[k]==b[k])
    need(b['hwmodel']=='GH100')
    fixture=dict(Overall=top,Device=device,KeyID=kid,DER=base64.b64encode(key).decode(),Nonce=req["nonce"],
                 UEID=old['ueid'],Model='GH100',Driver=old['x-nvidia-gpu-driver-version'],
                 VBIOS=old['x-nvidia-gpu-vbios-version'],ReceivedMS=int(times['received']*1000))
    with (dest/'fixture.json').open('x') as out:
        json.dump(fixture,out)
    return dict(result_code=0,source_report_sha256=source['report_sha256'],response_sha256=sha(raw),
                signer_spki_sha256=sha(key),issuer=a["iss"],signed_profile=a['x-nvidia-ver'],
                device_profile=b['x-nvidia-gpu-claims-version'],verdict=a['x-nvidia-overall-att-result'],
                token_count=2,algorithm='ES384',signatures_valid_at_receipt=True,device_digest_match=True,
                challenge_echo_match=True,issued=a['iat'],received=times['received'],
                local_hwmodel=old['hwmodel'],remote_hwmodel=b['hwmodel'],
                local_identity_and_versions_match=True,historical_capture=True,
                fresh_hardware_session=False,pod_binding=False,may_start=False,may_release=False)

if __name__=="__main__":
    os.umask(0o077)
    print(json.dumps(project(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
