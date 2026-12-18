"""One-shot software exercise. All device, attestation and model substitutes are explicitly labelled."""
from common import *
from bridge import proof_context,authorize_box,cpu_outputs
import subprocess as sp,random,sys,errno,re,uuid
ID=dict(uid=os.environ['UID_REAL'],node=os.environ['NODE'],image=os.environ['PIN_IMAGE'],cgroup=os.stat('/sys/fs/cgroup').st_ino)
BOXES=json.loads(Path('/data/boxes.json').read_bytes())
def call(fn,expected):
    try:fn()
    except Exception as e:
        if str(e)==expected:return
        raise
    raise ValueError('false acceptance '+expected)
def operation(mode):
    marker=nonce()
    e=json.loads(sp.check_output([sys.executable,'fixture.py',mode,marker]))
    if mode.endswith('connect'):
        e['received']=rpc('witness','seen',dict(marker=marker))['received']
    echo(dict(event='kernel_fixture',**e))
    check(e['cgroup']==ID['cgroup'],'cgroup')
    check((e['errno']==errno.EPERM if mode.startswith('deny') else e['errno']==0),'system result')
    if mode.endswith('connect'):check(e['received']==(mode=='connect'),'witness')
    return e
def infer(text):
    # Deterministic three-way CPU plumbing fixture. Labels and IDs are never inputs.
    t=text.lower()
    if any(w in t for w in ('student','education loan','tuition','fafsa')):return 'Student loan'
    if any(w in t for w in ('credit card','cardholder','card issuer','card balance')):return 'Credit card'
    return 'Credit reporting or other personal consumer reports'
def create(case,first=1,arm='guard',purpose='functional'):
    global recipient
    recipient=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    tkey=None # held in separate software service
    sid=nonce()
    session=rpc('kbs','begin',dict(session=sid,first=first,arm=arm,purpose=purpose,variant=case))
    d=dict(identity=ID,model_sha256=os.environ['MODEL'],session=sid,paths=[] if case=='gpu_deny' else PATHS,
           generation=1,mode='enforce',forbidden_port=32181)
    req=dict(actual=ID,d=d,challenge=session['challenge'],arm=arm,purpose=purpose,recipient=pub(recipient),variant=case)
    b=rpc('issuer','new',req)
    check(derive(d)==b['p'] and b['s']['d_hash']==digest(d),'D.P')
    echo(dict(event='session',case=case,arm=arm,purpose=purpose,bundle=b))
    return tkey,b
def request(case,tkey,b,lot,arm='guard',record=None,alternate=None,other_uid=None):
    sid=b['s']['session'];t0=mono()
    ident=ID if other_uid is None else dict(ID,uid=other_uid)
    q=rpc('kbs','ask',dict(session=sid,lot=lot,identity=ident))
    t=dict(session=sid,d_hash=digest(b['d']),p_hash=digest(b['p']),generation=1,uid=ID['uid'],node=ID['node'],
           cgroup=ID['cgroup'],fixture_hash=digest(b['fixture']),recipient=pub(recipient),lot=lot,nonce=q['nonce'],
           sequence=q['sequence'],heartbeat=stamp(),state='COMPLIANT',operation=record)
    if case=='violation':t['state']='VIOLATION'
    if case=='expired':t['heartbeat']-=16_000_000_000
    if case=='incomplete':t['state']='INCOMPLETE'
    mutations={'wrong_generation':('generation',2),'wrong_uid':('uid',str(uuid.uuid4())),'wrong_cgroup':('cgroup',ID['cgroup']+1),
               'wrong_lot':('lot',lot+1),'wrong_node':('node','other-node'),'wrong_challenge':('nonce',nonce()),'stale_sequence':('sequence',0)}
    if case in mutations:
        k,v=mutations[case];t[k]=v
    if case in ('wrong_d','wrong_p'):
        k=case[-1];t[k+'_hash']=digest(alternate[k])
    if case=='cross_session':b=dict(b,fixture=alternate['fixture'],fixture_sig=alternate['fixture_sig'])
    t['context']=proof_context(b,q)
    if arm=='guard':
        signed=rpc('signer','stamp',dict(sid=sid,index=q['sequence'],report=t))
        t,sig=signed['report'],signed['signature']
        if case=='bad_signature':sig=b64(bytes([raw(sig)[0]^1])+raw(sig)[1:])
    else:
        t=sig=None
    presented=recipient if case!='wrong_recipient' else rsa.generate_private_key(public_exponent=65537,key_size=2048)
    pop=b64(presented.sign(canon(q),pss(),hashes.SHA256()))
    obj=dict(session=sid,query=q,bundle=b,t=t,t_sig=sig,pop=pop,presented_recipient=pub(presented))
    reply=rpc('kbs','redeem',obj)
    dt=mono()-t0
    echo(dict(event='received_decision',id=digest(q),delivered=reply.get('delivered'),time=stamp()))
    docs=authorize_box(reply,q,recipient,BOXES)
    echo(dict(event='attempt',case=case,query=q,pop=pop,presented_recipient=pub(presented),t=obj['t'],signature=obj['t_sig'],presented_fixture=digest(b['fixture']),
              grant_ns=dt,documents=len(docs),reply={k:v for k,v in reply.items() if k!='wrapped'}))
    check(reply['id']==digest(q),'echoed request')
    check(reply['delivered']==('wrapped' in reply) and (len(docs)==10)==reply['delivered'],'key')
    return reply,docs,obj
def control(case,rep,other_uid=None):
    alt=None
    if case in ('wrong_d','wrong_p','cross_session'):_,alt=create('alternate')
    tk,b=create(case)
    if case.startswith('gpu_'):
        event=operation('open' if b['p']['paths'] else 'deny-open')
        echo(dict(event='device_fixture',session=b['s']['session'],marker=event['marker'],paths=b['p']['paths'],errno=event['errno']))
        return 'fixture_open' if event['errno']==0 else 'fixture_eperm'
    count=10 if case=='valid' else 4 if case in ('violation','revoke') else 1
    for lot in range(1,count+1):
        variant=case if lot==count else 'valid'
        record=None
        if variant=='violation':
            operation('connect')
            record=operation('deny-connect')
            operation('connect')
        if variant=='revoke':
            ts=stamp()
            result=rpc('issuer','revoke',b['s'])
            echo(dict(event='withdrawal',session=b['s']['session'],requested=ts,issuer_observed=result['observed'],confirmed=stamp()))
        reply,docs,obj=request(variant,tk,b,lot,record=record,alternate=alt,other_uid=other_uid)
        if case=='valid' and lot==1:
            call(lambda:rpc('kbs','redeem',obj),'spent')
            echo(dict(event='replay_rejected',id=reply['id']))
        if variant=='violation':
            cf=reply['counterfactual']
            check(cf['request']==reply['id'] and cf['would_release'] and not cf['delivered'] and not docs,'counterfactual')
        if variant=='valid':
            check(len(docs)==10,'missing decryption')
            trace=dict(event='classifications',session=b['s']['session'],lot=lot,outputs=cpu_outputs(docs,BOXES[str(lot)]['aad']['ids']))
            echo(trace)
            check(len(set(q['id'] for q in trace['outputs']))==10,'incomplete lot')
    return reply['verdict']['reason']
def costs():
    from matrix import orders
    for phase,rep,lot,pos,arm in orders():
        tk,b=create('cost',lot,arm,'cost')
        infer('warm up')
        start=mono()
        reply,docs,_=request('valid',tk,b,lot,arm)
        check(len(docs)==10,'cost delivery')
        results=cpu_outputs(docs,BOXES[str(lot)]['aad']['ids'])
        echo(dict(event='cost',phase=phase,session=b['s']['session'],rep=rep,lot=lot,arm=arm,position=pos,elapsed_ns=mono()-start,outputs=results))
    key=ec.generate_private_key(ec.SECP256R1())
    for i in range(1000):
        m={'index':i,'challenge':nonce()}
        ts=mono();sig=sign_ec(key,m);duration=mono()-ts
        verify_ec(pub(key),m,sig)
        echo(dict(event='software_signature',message=m,sig=sig,elapsed_ns=duration,key=pub(key)))
def main():
    echo(dict(event='start',id=ID,kind='DOCKER_CPU_FIXTURES',time=stamp(),pins=rpc('verifier','pins')))
    call(lambda:rpc('bao','pins'),'peer denied')
    d=dict(identity=ID,model_sha256=os.environ['MODEL'],session=nonce(),paths=['/tmp/not-authorized'],
           generation=1,mode='enforce',forbidden_port=32181)
    call(lambda:rpc('issuer','new',dict(actual=ID,d=d)),'OPA.refused')
    echo(dict(event='negative_access',peer_denied=True,opa_denied=True))
    for rep in range(10):
        for family,cases in FAMILIES.items():
            for case in cases:
                if case=='recreate':
                    tk,b=create(case)
                    reply,docs,_=request(case,tk,b,1)
                    echo(dict(event='uid_fixture',rep=rep,received=reply['live_uid'],delivered=reply['delivered']))
                    check(not docs and reply['live_uid']!=ID['uid'] and reply['verdict']['reason']==EXPECTED[case],'replacement UID fixture')
                    continue
                got=control(case,rep)
                echo(dict(event='result',family=family,case=case,rep=rep,got=got))
                check(got==EXPECTED[case],case+' '+got)
    costs()
    echo(dict(event='finished',time=stamp()))
if __name__=='__main__':main()
