"""Separate transport-contract smoke run. No hardware evidence or live recipients."""
from controller import *
from lab import pair, make, expect_rejection
from bridge import test_engine
from cryptography.exceptions import InvalidSignature
def run(lab,exe,cache):
    sys.path.insert(0,str(ROOT/'HCPU-R1-20261217'))
    from assets import corpus
    data=corpus(cache)
    original=(ROOT/'H100-activation-20261218-A3/assignment_control.py').read_text(encoding='utf-8')
    changed=with_recipient(original)
    check(changed!=original and changed.count('recipient_for_leaf(')==1,'attestation integration')
    expect_rejection(lambda:with_recipient(changed),ValueError)
    results=[]
    with tempfile.TemporaryDirectory() as td,pair(lab,exe) as (host,checker):
        for case in ('valid','deny','revoked'):
            b,recipient,snap,params,att,_=make(host,checker,Path(td)/'ledger.db',data,case,1)
            en=b.en
            s=en['session']
            a=dict(Session=s['ID'],Assignment=s['Assignment'],KeyName=s['KeyName'],Binding=en['binding'],Challenge=en['challenge'],Evidence=en['evidence'])
            pins=dict(s,Composite=sha(bytes(128)),Handle=0x81000001,Binding=en['binding'])
            check(profile(s,a,pins,b.recipient,int(time.time())+15)['Enrollment']==en,'enrollment')
            expect_rejection(lambda:profile(s,a,pins,pub(rsa.generate_private_key(public_exponent=65537,key_size=2048)),int(time.time())+15),ValueError)
            expect_rejection(lambda:profile(s,a,dict(pins,Cgroup='other'),b.recipient,int(time.time())+15),ValueError)
            expect_rejection(lambda:profile(s,a,pins,b.recipient,int(time.time())-1),ValueError)
            # Side effects here are simulations. The host lab produces a T and
            # its companion together. The broker still checks the exact spool bytes.
            current={}
            def pop(body):
                q=reports.strict(body)
                state=case if q['lot']==4 and case!='valid' else 'ok'
                record=host.ask(Op='issue',State=state,Request=q)
                report=raw(record['report'])
                snap.update(tip=sha(report),active=state!='revoked',checked=int(time.time()),expires=int(time.time())+15)
                current.update(q=q,report=report,signature=record['signature'])
                return prove(recipient,q)
            def host_sign(wire):
                x=reports.strict(wire)
                check(x['Request']==current['q'] and x['ReportSequence']==reports.strict(current['report'])['status']['evidenceSequence'],'host request')
                return canon(dict(signature=current['signature'],native_sha256=sha(current['report'])))
            try:
                for lot in range(1,5):
                    q,reply=release_one(b,lot,lambda:current['report'],host_sign,pop)
                    calls=[]
                    def generate(text):
                        calls.append(1)
                        return test_engine(text)
                    outputs=consume_one(q,reply,recipient,b.boxes,generate)
                    permit=lot<4 or case=='valid'
                    check(len(outputs)==len(calls)==10*int(permit) and reply['delivered']==permit,'unexpected execution')
                    if lot==4:results.append(dict(case=case,decision=reply['verdict']['reason'],classifier_calls=len(calls)))
            finally:b.close()
    print(json.dumps(dict(scope='local adapter smoke only',fourth_lot=results,hardware_count=0),sort_keys=True,indent=2))
if __name__=='__main__':run(*(Path(q).resolve() for q in sys.argv[1:4]))
