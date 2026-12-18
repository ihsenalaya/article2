"""Private CPU rehearsal only. No network, hardware device, cloud, or external credentials."""
from broker import *
from cryptography.exceptions import InvalidSignature
from common import pub,AESGCM,ec,serialization
from bridge import cpu_outputs
import shutil,os,uuid,contextlib,copy
IMAGE='sha256:30b9083edd52697db58435f741da552408285bb4bcee0b08bd30e0c7379f8293'
DOCKER=['docker','--context','desktop-linux']
def docker(*args,body=None,timeout=25):
    return subprocess.run(DOCKER+list(args),input=body,capture_output=True,timeout=timeout)
def ok(*args,body=None):
    p=docker(*args,body=body)
    if p.returncode!=0:raise ValueError((p.stderr or p.stdout)[-240:].decode(errors='replace'))
    return p.stdout
class Checker(IsolatedVerifier):
    def __init__(self,name):
        self.name=name
        check(ok('exec',name,'sha256sum','/test/verify-evidence').decode().split()[0]==PIN,'verifier drift')
    def attest(self,params,hello,att):
        check(att['AK']==hello['AK'] and params['Session']['KeyName']==hello['KeyName'] and all(att[k]==v for k,v in params.items()),'untrusted enrollment or AK')
        out=reports.strict(ok('exec','-i',self.name,'/test/lab','verify',body=canon(att)))
        check(out['enrollment']['session']==params['Session'],'session')
        return out
    def run(self,policy,point,binding,report):
        # Pass evidence over stdin. The native executable receives ordinary immutable files within tmpfs.
        script='set -eu; umask 077; d=$(mktemp -d); trap \'rm -f "$d/p" "$d/t"; rmdir "$d"\' EXIT; IFS= read -r p; printf %s "$p" >"$d/p"; cat >"$d/t"; /test/verify-evidence -policy-file "$d/p" -evidence-file "$d/t" -p256-public-hex "$1" -trust-binding-sha256 "$2" -max-age 15s -max-authorization-age 15s'
        check(b'\n' not in policy,'policy must be compact')
        return docker('exec','-i',self.name,'/bin/sh','-c',script,'v',point,binding,body=policy+b'\n'+report)
class Host:
    def __init__(self,p):
        self.proc=p
        self.hello=self.recv()
    def recv(self):
        line=self.proc.stdout.readline()
        if not line:raise RuntimeError(self.proc.stderr.read()[-500:].decode(errors='replace'))
        return reports.strict(line)
    def ask(self,**obj):
        self.proc.stdin.write(canon(obj)+b'\n')
        self.proc.stdin.flush()
        return self.recv()
@contextlib.contextmanager
def pair(lab,exe):
    check(ok('context','inspect','desktop-linux','--format','{{.Endpoints.docker.Host}}').decode().strip()=='npipe:////./pipe/dockerDesktopLinuxEngine','desktop endpoint')
    check(sha(exe.read_bytes())==PIN,'A11 verifier')
    name='rg-c2-'+uuid.uuid4().hex[:12]
    label='rg.local.owner='+name
    verifier=name+'-verify'
    common=['run','--rm','--pull=never','--label',label,'--network','none','--read-only','--cap-drop','ALL',
            '--memory=96m','--pids-limit','40','--security-opt=no-new-privileges','--tmpfs','/tmp:rw,noexec,nosuid,size=20m',
            '--mount','type=bind,source='+str(lab)+',target=/test/lab,readonly','--entrypoint','/bin/sh']
    p=None
    try:
        ok(*common,'--name',verifier,'--mount','type=bind,source='+str(exe)+',target=/test/verify-evidence,readonly','-d',IMAGE,'-c','exec sleep 300')
        checker=Checker(verifier)
        script='set -eu; umask 077; mkdir /tmp/state; export RG_TEST_SWTPM=/tmp/state/emu.sock; swtpm socket --tpm2 --tpmstate dir=/tmp/state --server type=unixio,path=$RG_TEST_SWTPM --ctrl type=unixio,path=/tmp/state/ctrl --flags not-need-init,startup-clear --daemon; exec /test/lab'
        p=subprocess.Popen(DOCKER+common+['--name',name,'-i',IMAGE,'-c',script],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        yield Host(p),checker
    finally:
        if p is not None:
            p.stdin.close()
            try:p.wait(timeout=4)
            except subprocess.TimeoutExpired:pass
        for cid in ok('ps','-aq','--filter','label='+label).decode().split():
            if ok('inspect','--format','{{.Name}}',cid).decode().strip() in ('/'+name,'/'+verifier):
                docker('rm','-f',cid)
        check(not ok('ps','-aq','--filter','label='+label).strip(),'container cleanup')
def make(host,checker,journal,corpus,scenario,rep):
    keys,boxes={},{}
    for lot in range(1,11):
        docs=[dict(id=x['id'],text=x['text']) for x in corpus[10*(lot-1):10*lot]]
        aad=dict(batch=lot,ids=[x['id'] for x in docs])
        k=AESGCM.generate_key(256)
        iv=os.urandom(12)
        keys[str(lot)]=k
        boxes[str(lot)]=dict(aad=aad,data=b64(iv+AESGCM(k).encrypt(iv,canon(docs),canon(aad))))
    r=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ctx=dict(ID=nonce(),Nonce=nonce(),Decision=nonce(),Policy=nonce(),Node='local-emulated',UID=str(uuid.uuid4()),
        Cgroup='123',Generation=2,KeyName=host.hello['KeyName'],Recipient=enrollment_recipient(r),
        GPU='fixture-no-hardware',Assignment=nonce(),Image=nonce(),Model=nonce())
    params=dict(Session=ctx,Anchor=dict(Lot=1,Sequence=1,Nonce=nonce()),CPU=nonce(),GPU=nonce())
    att=host.ask(Op='enroll',Params=params)
    held=checker.attest(params,host.hello,att)
    en=held['enrollment']
    policy=canon(held['policy'])
    snap=dict(enrollment=digest(en),point=held['point'],policy=sha(policy),recipient=ctx['Recipient'],
        platform=True,allocation=True,certificate=True,derivation=True,identity=True,continuous_chain=True,
        enforce=True,active=True,checked=int(time.time()),expires=int(time.time())+15)
    def live():return dict(snap)
    # Platform, D, P, UID, enforcement and GPU are synthetic here. The TPM, native
    # cryptographic checks, broker challenge and encrypted test release all execute.
    def open_session():
        return Broker(journal,checker,en,held['point'],pub(r),policy,boxes,keys,live)
    broker=open_session()
    return broker,r,snap,params,att,open_session

def expect_rejection(f,exc=Exception):
    try:f()
    except exc as err:return type(err).__name__
    raise AssertionError('unexpected acceptance')
def exercise(host,checker,journal,data,scenario,rep,log):
    broker,r,snap,params,att,reopen=make(host,checker,journal,data,scenario,rep)
    def record(data):
        with (journal.parent/'signatures.jsonl').open('ab') as stream:
            stream.write(canon(dict(scenario=scenario,rep=rep,**data))+b'\n')
    record(dict(enrollment=broker.en,attestation=att,point=broker.point,recipient=broker.recipient))
    try:
        if scenario=='valid' and rep==1:
            for field in ('QuoteSignature','CertSignature'):
                wrong=copy.deepcopy(att)
                b=raw(wrong['Proof'][field])
                wrong['Proof'][field]=b64(bytes([b[0]^1])+b[1:])
                expect_rejection(lambda:checker.attest(params,host.hello,wrong),ValueError)
            expect_rejection(lambda:broker.ask(2),ValueError)
        total=10 if scenario=='valid' else 4 if scenario in ('deny','revoked') else 1
        previous=''
        events=[]
        seq=0
        for lot in range(1,total+1):
            if scenario in ('valid','deny','revoked') and lot in (1,4):
                additional=raw(host.ask(Op='report-only',State='ok')['report'])
                item=reports.strict(additional)
                st=validate_identity(item,broker.en['session'],broker.en['binding'])
                seq+=1
                check(st['evidenceSequence']==seq and st.get('previousEvidenceDigest','')==previous,'intermediate report')
                previous=st['signature']['payloadDigest']
                check(assess(st,live_verdict(checker,broker.policy,broker.point,broker.en['binding'],additional),int(time.time()))=='T.conforming','intermediate verifier')
                record(dict(report=b64(additional),kind='monitor'))
            q=broker.ask(lot)
            state=scenario if lot==4 and scenario in ('deny','revoked') else 'ok'
            if scenario=='incomplete':state='incomplete'
            if state=='revoked':snap['active']=False
            response=host.ask(Op='extend-lab-PCR' if scenario=='pcr' else 'issue',State=state,Request=q)
            report=raw(response['report'])
            item=reports.strict(report)
            s=item['status']
            seq+=1
            check(s['evidenceSequence']==seq and s.get('previousEvidenceDigest','')==previous,'predecessor')
            previous=s['signature']['payloadDigest']
            snap.update(tip=sha(report),checked=int(time.time()),expires=int(time.time())+15)
            pop=prove(r,q)
            record(dict(report=b64(report),kind='release',q=q,signature=response.get('signature'),pop=pop))
            if scenario in ('pcr','incomplete'):
                reason=response['refused']
                check('signature' not in response and ('PolicyPCR' in reason if scenario=='pcr' else 'incomplete' in reason),'signer refusal')
                expect_rejection(lambda:broker.redeem(q,report,b64(b''),pop),InvalidSignature)
                expect_rejection(lambda:broker.ask(2),ValueError)
                log(dict(scenario=scenario,rep=rep,lot=lot,id=digest(q),result='PCR rejected' if scenario=='pcr' else 'incomplete rejected',delivered=False,documents=0))
                return
            sig=response['signature']
            if scenario=='bad_signature':
                sig=b64(b'bad')
            if scenario=='wrong_recipient':
                pop=prove(rsa.generate_private_key(public_exponent=65537,key_size=2048),q)
            if scenario=='stale':snap['checked']-=16
            if scenario=='different_report':report+=b' '
            if scenario=='allocation':snap['allocation']=False
            if scenario=='wrong_lot':q=dict(q,lot=2)
            if scenario not in ('valid','deny','revoked'):
                why=expect_rejection(lambda:broker.redeem(q,report,sig,pop),InvalidSignature if scenario in ('wrong_recipient','bad_signature') else ValueError)
                expect_rejection(lambda:broker.redeem(q,report,response['signature'],prove(r,q)),ValueError)
                log(dict(scenario=scenario,rep=rep,lot=lot,id=digest(q),result='rejected',error_type=why,delivered=False,documents=0))
                return
            reply=broker.redeem(q,report,sig,pop)
            verdict=reply['verdict']
            docs=authorize_box(reply,q,r,broker.boxes)
            out=cpu_outputs(docs,broker.boxes[str(lot)]['aad']['ids']) if docs else []
            event=dict(report_seq=seq,scenario=scenario,rep=rep,lot=lot,id=reply['id'],native_sha256=sha(report),
                       result=verdict['reason'],delivered=reply['delivered'],documents=len(out),verified=verdict['signature_verified'],
                       valid=verdict['valid'],compliant=verdict['authorized_and_compliant'],simulated_without_T=verdict['same_request_without_T_would_pass'])
            log(event)
            check(verdict['signature_verified'] and verdict['valid'],'valid signed report')
            if state=='ok':
                check(reply['delivered'] and len(out)==10,'missing test key')
            else:
                check(not out and not reply['delivered'] and 'wrapped' not in reply and verdict['reason']==('T.violation' if scenario=='deny' else 'D.revoked'),'missing fourth refusal')
                check(event['simulated_without_T']==(scenario=='deny'),'counterfactual')
                expect_rejection(lambda:broker.ask(5),ValueError)
            if lot==1:
                expect_rejection(lambda:broker.redeem(q,report,sig,pop),ValueError)
            events.append(event)
        check(len(events)==total,'missing')
    finally:
        broker.close()
    import sqlite3
    expect_rejection(reopen,sqlite3.IntegrityError)

def run(lab,exe,cache,out,reps):
    check(reps in (1,10),'smoke or full local run')
    sys.path.insert(0,str(ROOT/'HCPU-R1-20261217'))
    from assets import corpus
    data=corpus(cache)
    out.mkdir(parents=True,exist_ok=False)
    start=time.monotonic()
    with (out/'events.jsonl').open('xb') as f:
        def log(row):
            f.write(canon(row)+b'\n')
            f.flush()
        with pair(lab,exe) as (host,checker):
            print('isolated TPM ready',flush=True)
            for i in range(1,reps+1):
                for case in ('valid','deny','revoked'):
                    exercise(host,checker,out/'broker.sqlite',data,case,i,log)
                print('completed local block',i,flush=True)
            for case in ('wrong_lot','bad_signature','different_report','wrong_recipient','allocation','stale','incomplete','pcr'):
                exercise(host,checker,out/'broker.sqlite',data,case,1,log)
    summary=dict(scope='swtpm-local',hardware_E10=0,blocks=reps,elapsed_s=round(time.monotonic()-start,3),cleanup=True,
                 image=IMAGE,lab=sha(lab.read_bytes()),verifier=PIN)
    (out/'finished.json').write_bytes(canon(summary))
    print(summary)
if __name__=='__main__':run(*(Path(x).resolve() for x in sys.argv[1:5]),int(sys.argv[5]))
