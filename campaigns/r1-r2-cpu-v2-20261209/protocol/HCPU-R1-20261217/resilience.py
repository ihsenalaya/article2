"""Fault controls, outside the count. Run after immutable main logs have been exported."""
from lab import *
def verify(out):
    lock()
    check((out/'done.json').exists(),'main experiment not exported')
    before=json.loads(k('get','pod','work','-ojson'))['metadata']['uid']
    data=k('exec','-i','work','--','python','-',body=b"""
from client import *
import socket
import client as active
tk,b=create('recovery-only')
s=b['s']
q=rpc('kbs','ask',dict(session=s['session'],identity=ID,lot=1))
t=dict(session=s['session'],uid=ID['uid'],node=ID['node'],cgroup=ID['cgroup'],generation=1,recipient=pub(active.recipient),d_hash=digest(b['d']),p_hash=digest(b['p']),fixture_hash=digest(b['fixture']),lot=1,nonce=q['nonce'],sequence=1,heartbeat=stamp(),state='COMPLIANT')
request=dict(session=s['session'],bundle=b,t=t,t_sig=sign_ec(tk,t),query=q,pop=b64(active.recipient.sign(canon(q),pss(),hashes.SHA256())))
n=rpc('kbs','count')['spent']
h=http.client.HTTPSConnection('kbs',8443,timeout=10,context=context())
h.request('POST','/redeem',canon(request),{'Content-Type':'application/json'})
h.close()
for _ in range(25):
    if rpc('kbs','count')['spent']==n+1:break
    time.sleep(.2)
check(rpc('kbs','count')['spent']==n+1,'unconfirmed request')
call(lambda:rpc('kbs','redeem',request),'spent')
check(rpc('kbs','count')['spent']==n+1,'reissued')
call(lambda:rpc('kbs','begin',dict(session=s['session'],first=1,arm='guard',purpose='functional')),'session reused')
# The dropped response is deliberately never interpreted as an observed decryption.
try:
    ctx=ssl.create_default_context(cafile='/private/ca.crt')
    h=http.client.HTTPSConnection('kbs',8443,timeout=4,context=ctx)
    h.request('POST','/count',b'{}')
    h.getresponse()
except (ssl.SSLError,ConnectionError,http.client.RemoteDisconnected):pass
else:raise ValueError('missing client certificate accepted')
echo(dict(request=digest(q),count_before=n,count_after=n+1,lost_response=True,observed_decryption=None,replay='spent',duplicate_session='rejected',no_client_cert='rejected'))
""")
    observed=json.loads(data.splitlines()[-1])
    log=[json.loads(line) for line in k('logs','kbs').splitlines() if line.startswith(b'{') and line.endswith(b'}')]
    receipt,=[e for e in log if e.get('id')==observed['request']]
    check(receipt['live_uid']==before and receipt['delivered'],'KBS receipt')
    result={'connection_loss':observed,'receipt':receipt,'out_of_count':True}
    result['local_preflight']=json.loads(k('exec','-i','work','--','python','-',body=(root/'h0.py').read_bytes()))
    check(not result['local_preflight']['attested'],'hardware claim')
    with (out/'resilience.json').open('x') as stream:json.dump(result,stream,sort_keys=True,indent=2)
    print('Connection loss, replay, session reuse, mTLS and local preflight confirmed')
if __name__=='__main__':verify(Path(sys.argv[1]))
