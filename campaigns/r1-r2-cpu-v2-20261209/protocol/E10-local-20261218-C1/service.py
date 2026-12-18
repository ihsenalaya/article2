"""Local isolated CPU rehearsal. All attestation fields below are explicitly simulated."""
from common import *
from bridge import proof_context,evaluate_chain,release_ok
from matrix import orders
import subprocess as sp, socketserver, http.server, urllib.error
ROLE_RULES={'opa':{'issuer'},'bao':{'issuer','verifier'},'issuer':{'work','kbs','verifier'},
            'verifier':{'kbs','work'},'kbs':{'work'},'witness':{'work'},'work':set(),'signer':{'issuer','work'}}
STATE={}
LOCK=threading.RLock()
TOKEN=nonce()
def api(url,body=None):
    req=urllib.request.Request(url,data=canon(body) if body is not None else None,headers={'Content-Type':'application/json'})
    if ROLE=='bao':req.add_header('X-Vault-Token',TOKEN)
    with urllib.request.urlopen(req,timeout=10) as r:
        return json.loads(r.read() or b'{}')
def prepare():
    if ROLE in ('opa','bao'):
        if ROLE=='opa':
            argv=['/app/opa','run','--server','--addr=127.0.0.1:8181','policy.rego']
            health='http://127.0.0.1:8181/health'
        else:
            argv=['/app/bao','server','-dev','-dev-listen-address=127.0.0.1:8200']
            health='http://127.0.0.1:8200/v1/sys/health'
        # The dev server may print credentials. Never forward its console.
        service=sp.Popen(argv,env=dict(os.environ,BAO_DEV_ROOT_TOKEN_ID=TOKEN,VAULT_DEV_ROOT_TOKEN_ID=TOKEN),
                          stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        for i in range(120):
            check(service.poll() is None,'local binary exited')
            try:api(health);break
            except Exception:time.sleep(.25)
        else:raise RuntimeError('startup deadline')
        if ROLE=='bao':
            api('http://127.0.0.1:8200/v1/sys/mounts/transit',{'type':'transit'})
            for k in ('decision','fixture'):
                api('http://127.0.0.1:8200/v1/transit/keys/'+k,{'type':'ed25519','exportable':False})
                STATE[k]=api('http://127.0.0.1:8200/v1/transit/keys/'+k)['data']['keys']['1']['public_key']
    if ROLE=='kbs':
        STATE['keys']=json.loads(Path('/data/keys.json').read_bytes())
        STATE['box']=json.loads(Path('/data/hash.json').read_bytes())
        STATE['costs']=iter(orders())
        STATE['remaining']=[v for _ in range(10) for vs in FAMILIES.values() for case in vs for v in ((['alternate'] if case in ('wrong_d','wrong_p','cross_session') else [])+[case])]
        STATE['seen']=set()
        STATE['sessions']={}
        STATE['closed']=set()
        STATE['begun']=set()
    if ROLE=='witness':
        STATE['seen']=set()
        class Receive(socketserver.BaseRequestHandler):
            def handle(self):
                payload=self.request.recv(128).decode()
                if len(payload)==64:
                    with LOCK:
                        check(payload not in STATE['seen'],'marker reuse')
                        STATE['seen'].add(payload)
                        echo(dict(event='received',marker=payload,time=stamp()))
                    self.request.sendall(b'ack')
        w=socketserver.ThreadingTCPServer(('0.0.0.0',32181),Receive)
        threading.Thread(target=w.serve_forever,daemon=True).start()
def issue(path,o,peer):
    if path=='active':return {'active':o['session'] in STATE and not STATE[o['session']]['revoked']}
    if path=='revoke':
        check(peer=='work','peer')
        STATE[o['session']]['revoked']=True
        return {'observed':stamp()}
    check(path=='new' and peer=='work','issuer access')
    d=o['d']
    allowed=rpc('opa','evaluate',{'request':d,'expected':o['actual'],'image':os.environ['PIN_IMAGE'],'model':os.environ['MODEL']})
    check(allowed['result'] and d['session'] not in STATE,'OPA.refused')
    sig=rpc('bao','sign',{'key':'decision','body':d})['signature']
    o['t_pub']=rpc('signer','enroll',dict(sid=d['session']))['point']
    p=derive(d)
    s=dict(session=d['session'],challenge=o['challenge'],t_pub=o['t_pub'],recipient=o['recipient'],purpose=o['purpose'],variant=o['variant'],arm=o['arm'],d_hash=digest(d),p_hash=digest(p))
    proof=dict(kind='SOFTWARE_FIXTURE_ONLY',issued=stamp(),binding=bound(s),session=s['session'],
               certified=True,pcr=True,assigned=True,t_key=s['t_pub'],gpu='fixture-0',node=d['identity']['node'])
    variant=o['variant']
    if variant=='uncertified':proof['certified']=False
    if variant=='unapproved_boot':proof['pcr']=False
    if variant=='stale_gpu':proof['issued']-=600_000_000_000
    if variant=='unassigned_gpu':proof['assigned']=False
    ps=rpc('bao','sign',{'key':'fixture','body':proof})['signature']
    STATE[s['session']]={'revoked':False}
    return dict(s=s,d=d,d_sig=sig,p=p,fixture=proof,fixture_sig=ps)
def base(bundle):
    s,d,p,f=[bundle[k] for k in ('s','d','p','fixture')]
    if 'pins' not in STATE:STATE['pins']=rpc('bao','pins')
    pins=STATE['pins']
    try:verify_ed(pins['decision'],d,bundle['d_sig'])
    except Exception:raise ValueError('D.signature')
    try:verify_ed(pins['fixture'],f,bundle['fixture_sig'])
    except Exception:raise ValueError('fixture.signature')
    check(d['session']==s['session'] and s['d_hash']==digest(d),'D.context')
    check(p==derive(d) and s['p_hash']==digest(p),'P.derive')
    check(f['session']==s['session'],'fixture.session')
    check(f['binding']==bound(s) and f['t_key']==s['t_pub'],'fixture.binding')
    check(f['kind']=='SOFTWARE_FIXTURE_ONLY','kind')
    check(f['certified'],'fixture.certification')
    check(f['pcr'],'fixture.pcr')
    check(f['assigned'] and f['node']==d['identity']['node'],'fixture.assignment')
    check(0<=stamp()-f['issued']<=120_000_000_000,'fixture.freshness')
def verify(o,omit_t=False):
    b=o['bundle'];s=b['s'];t=o['t'];q=o['query']
    ok=False
    try:
        base(b)
        check(q['session']==s['session'],'session')
        check(q['variant']==s['variant'] and q['purpose']==s['purpose'] and q['arm']==s['arm'],'session scope')
        check(o['live_uid']==q['identity']['uid'] and q['identity']==b['d']['identity'],'pod.identity')
        check(o['presented_recipient']==s['recipient'],'possession')
        try:load(s['recipient']).verify(raw(o['pop']),canon(q),pss(),hashes.SHA256())
        except Exception:raise ValueError('possession')
        check(rpc('issuer','active',s)['active'],'D.revoked')
        ok=True
        if omit_t:return dict(valid=True,authorized_and_compliant=True,reason='simulated',base_ok=True)
        if q['arm']=='control':
            check(t is None and q['purpose']=='cost','control scope')
        else:
            try:verify_ec(s['t_pub'],t,o['t_sig'])
            except Exception:raise ValueError('T.signature')
            expected=dict(session=s['session'],d_hash=s['d_hash'],p_hash=s['p_hash'],generation=b['p']['generation'],
                          uid=b['p']['uid'],node=b['p']['node'],cgroup=b['p']['cgroup'],fixture_hash=digest(b['fixture']),
                          recipient=s['recipient'],lot=q['lot'],nonce=q['nonce'],sequence=q['sequence'])
            for k,v in expected.items():check(t[k]==v,'T.'+k)
            check(t['context']==proof_context(b,q),'T.binding')
            evaluate_chain(o['previous'],t)
            check(0<=stamp()-t['heartbeat']<=15_000_000_000,'T.freshness')
            check(t['state']!='INCOMPLETE','T.incomplete')
            if t['state']=='VIOLATION':
                check(t['operation']['op']=='deny-connect' and t['operation']['errno']==1 and t['operation']['received'] is False,'T.witness')
                return dict(valid=True,authorized_and_compliant=False,reason='T.violation',base_ok=True)
            check(t['state']=='COMPLIANT','T.state')
        return dict(valid=True,authorized_and_compliant=True,reason='grant',base_ok=True)
    except ValueError as exc:
        return dict(valid=False,authorized_and_compliant=False,reason=str(exc),base_ok=ok)
def signer(path,o,peer):
    # A distinct software signer. It never has the recipient private key or the data keys.
    sid=o['sid']
    if path=='enroll':
        check(peer=='issuer' and sid not in STATE,'signer registration')
        k=ec.generate_private_key(ec.SECP256R1())
        STATE[sid]=dict(key=k,current=0,previous='')
        return dict(point=pub(k))
    check(path=='stamp' and peer=='work' and sid in STATE,'signer peer')
    row=STATE[sid]
    t=o['report']
    check(t['session']==sid and o['index']==row['current']+1,'signer order')
    # Deliberately different number spaces for evidence and releases.
    row['current']+=1
    t.update(report_sequence=100+row['current'],previous_digest=row['previous'],loss_unknown=False,dropped=0)
    sig=sign_ec(row['key'],t)
    row['previous']=digest(t)
    return dict(report=t,signature=sig)
def current_uid(variant):
    # Explicit simulated Pod replacement, never credited as an actual Pod.
    return os.environ['UID_NEXT' if variant=='recreate' else 'UID_REAL']
def kbs(path,o):
    if path=='begin':
        sid=o['session']
        check(sid not in STATE['sessions'],'session reused')
        variant=o['variant']
        if STATE['remaining']:
            check((variant,o['arm'],o['purpose'],o['first'])==(STATE['remaining'][0],'guard','functional',1),'functional slot')
            STATE['remaining'].pop(0)
        else:
            slot=next(STATE['costs'],None)
            check(slot is not None and (variant,o['purpose'],o['first'],o['arm'])==('cost','cost',slot[2],slot[4]),'cost slot')
        c=nonce()
        STATE['sessions'][sid]=dict(challenge=c,variant=variant,previous=dict(previous_digest='',report_sequence=0),current=0,first=o['first'],purpose=o['purpose'],arm=o['arm'])
        return dict(challenge=c)
    if path=='count':return {'spent':len(STATE['seen'])}
    if path=='deny-test':raise ValueError('unreachable')
    s=STATE['sessions'][o['session']]
    if path=='ask':
        check('pending' not in s and o['session'] not in STATE['closed'],'pending or closed')
        check(1<=o['lot']<=10 and o['lot']==s['first']+s['current'],'batch order')
        check(s['arm']=='guard' or (s['purpose']=='cost' and s['arm']=='control'),'arm')
        check(s['purpose']!='cost' or s['current']==0,'one release per cost block')
        q=dict(session=o['session'],nonce=nonce(),identity=o['identity'],sequence=s['current']+1,
               variant=s['variant'],box_digest=STATE['box'][str(o['lot'])],
               issued=stamp(),lot=o['lot'],arm=s['arm'],purpose=s['purpose'])
        s['pending']=q
        return q
    check(path=='redeem','unknown path')
    q=o['query'];b=o['bundle']
    check(q['nonce'] not in STATE['seen'],'spent')
    check(s.get('pending')==q and q['session']==o['session'],'challenge mismatch')
    check(b['s']['challenge']==s['challenge'],'session challenge')
    check(0<=stamp()-q['issued']<=15_000_000_000,'request expired')
    STATE['seen'].add(q['nonce']);del s['pending']
    s['current']+=1
    token=digest(q)
    received=stamp()
    observed=current_uid(s['variant'])
    o=dict(o,previous=s['previous'])
    echo(dict(event='reserved',id=token,received=received,sequence=q['sequence'],lot=q['lot']))
    verdict=rpc('verifier','verify',dict(o,live_uid=observed))
    allow=release_ok(verdict)
    check(0<=stamp()-q['issued']<=15_000_000_000,'deadline at delivery')
    out=dict(live_uid=observed,received=received,id=token,verdict=verdict,delivered=allow)
    if allow:
        if q['arm']=='guard':
            s['previous']=dict(previous_digest=digest(o['t']),report_sequence=o['t']['report_sequence'])
        if q['lot']==10 or s['purpose']=='cost':STATE['closed'].add(q['session'])
        key=raw(STATE['keys'][str(q['lot'])])
        out['wrapped']=b64(load(b['s']['recipient']).encrypt(key,oaep(q)))
    else:
        STATE['closed'].add(o['session'])
    if verdict['reason']=='T.violation':
        # The simulator has no key-release call. Reuse the identical verified request.
        simulated=rpc('verifier','counterfactual',dict(o,live_uid=observed))
        out['counterfactual']=dict(request=token,base_ok=simulated['base_ok'],would_release=simulated['valid'] and simulated['authorized_and_compliant'],delivered=False)
    out['finished']=stamp()
    echo(dict(event='decision',**{k:v for k,v in out.items() if k!='wrapped'}))
    return out
def process(path,o,peer):
    if ROLE=='signer':return signer(path,o,peer)
    if ROLE=='opa':
        r=api('http://127.0.0.1:8181/v1/data/rg/grant',{'input':o})
        echo(dict(event='opa',id=digest(o['request']),result=r['result']))
        return r
    if ROLE=='bao':
        if path=='pins':return {k:STATE[k] for k in ('decision','fixture')}
        check(peer=='issuer' and path=='sign' and o['key'] in ('decision','fixture'),'signer')
        r=api('http://127.0.0.1:8200/v1/transit/sign/'+o['key'],dict(input=b64(canon(o['body']))))
        sig=r['data']['signature']
        check(sig.startswith('vault:v1:') or sig.startswith('openbao:v1:'),'key version')
        return dict(signature=sig.split(':')[-1])
    if ROLE=='issuer':return issue(path,o,peer)
    if ROLE=='verifier':
        if path=='pins':return rpc('bao','pins')
        if peer=='kbs' and path=='counterfactual':
            # No delivery capability here. Verify the very same request with just T omitted.
            check(o['query']['lot']==4 and o['query']['variant']=='violation','counterfactual scope')
            r=verify(o,True)
            echo(dict(event='without_T',id=digest(o['query']),base_ok=r['base_ok']))
            return r
        check(peer=='kbs' and path=='verify','verifier peer')
        r=verify(o);echo(dict(event='verify',id=digest(o['query']),**r));return r
    if ROLE=='kbs':return kbs(path,o)
    if ROLE=='witness':
        seen=o['marker'] in STATE['seen']
        echo(dict(event='observed',marker=o['marker'],received=seen,time=stamp()))
        return dict(received=seen)
    raise ValueError('no endpoint')
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*a):pass
    def do_POST(self):
        try:
            peer=dict(y[0] for y in self.connection.getpeercert()['subject'])['commonName']
            check(peer in ROLE_RULES[ROLE],'peer denied')
            n=int(self.headers['Content-Length'])
            check(0<=n<=65536,'length')
            data=json.loads(self.rfile.read(n))
            with LOCK:result=process(self.path[1:],data,peer)
            code=200
        except ValueError as e:
            self.close_connection=True
            code,result=403,{'error':str(e)[:72]}
        except Exception as e:code,result=500,{'error':type(e).__name__}
        body=canon(result)
        try:
            self.send_response(code);self.send_header('Content-Length',str(len(body)))
            if self.close_connection:self.send_header('Connection','close')
            self.end_headers();self.wfile.write(body)
        except (ConnectionError,ssl.SSLError):
            echo(dict(event='reply_interrupted',status=code))
            self.close_connection=True
    def handle(self):
        try:super().handle()
        except (ConnectionError,ssl.SSLError):
            self.close_connection=True
if __name__=='__main__':
    prepare()
    server=http.server.ThreadingHTTPServer(('0.0.0.0',8443),Handler)
    server.socket=context(True).wrap_socket(server.socket,server_side=True)
    echo(dict(event='ready',role=ROLE))
    server.serve_forever()
