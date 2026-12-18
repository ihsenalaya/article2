"""Controller integration for the protected K3s host.
This module cannot enroll hardware or accept a point from a Pod. It requires the
existing independent assignment verifier and an authenticated prelaunch relay.
"""
from broker import *
from common import pub,serialization
import re
def delivery_id(recipient):
    data=raw(recipient)
    k=load(recipient)
    check(isinstance(k,rsa.RSAPublicKey) and k.key_size>=2048 and k.public_numbers().e==65537,'delivery key')
    check(k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)==data,'recipient encoding')
    return sha(data)

def with_recipient(assignment_source):
    """Adapt only the initial attestation step after the A11 source has been assembled.
    The controller must supply recipient_for_leaf via the private authenticated relay.
    The statement, challenge construction and original assignment checks stay in place.
    """
    before="Recipient=sha(bytes.fromhex(pub(release))),GPU=m['GPU']"
    after="Recipient=delivery_id(recipient_for_leaf(session,m,alloc,pin)),GPU=m['GPU']"
    check(assignment_source.count(before)==1 and assignment_source.count('def attestation(')==1,'unexpected controller revision')
    changed=assignment_source.replace(before,after)
    compile(changed,'<E10 controller>','exec')
    return changed

def profile(ctx,authority,trust,recipient,expires):
    """Use only the outputs of the pinned, independently verified enrollment.
    A signer profile alone never grants a data key.
    """
    check(authority['Session']==ctx['ID'] and ctx['Assignment']==authority['Assignment'] and
          authority['KeyName']==ctx['KeyName'] and delivery_id(recipient)==ctx['Recipient'],'assignment pins')
    check(trust['Binding']==authority['Binding'],'TPM binding')
    for k in ('KeyName','UID','Node','Cgroup','Decision','Policy','Generation'):
        check(trust[k]==ctx[k],'pin mismatch '+k)
    check(type(trust['Handle']) is int and 0x81000000<=trust['Handle']<=0x81ffffff,'persistent key handle')
    for k in ('Composite','Binding','Decision','Policy'):
        check(re.fullmatch('[a-f0-9]{64}',trust[k]),'digest '+k)
    check(type(expires) is int and int(time.time())<expires<=int(time.time())+120,'short-lived enrollment')
    pin={k:trust[k] for k in ('Handle','KeyName','Composite','Binding','Node','UID','Cgroup','Decision','Policy','Generation')}
    en=dict(session=ctx,binding=authority['Binding'],challenge=authority['Challenge'],evidence=authority['Evidence'])
    return dict(Pin=pin,Enrollment=en,Expires=expires)

def release_one(broker,lot,read_tip,host_sign,recipient_proof):
    """Controller transport functions are pinned independently of the workload.
    host_sign forwards only the body to rg-sign-lot on the enrolled host.
    read_tip returns exact native bytes collected off-host, including on refusal.
    recipient_proof signs the broker challenge inside the recipient process.
    """
    request=broker.ask(lot)
    proof=recipient_proof(canon(request))
    report=read_tip()
    s=validate_identity(reports.strict(report),broker.en['session'],broker.en['binding'])
    answer=reports.strict(host_sign(canon(dict(Request=request,ReportSequence=s['evidenceSequence']))))
    check(set(answer)=={'signature','native_sha256'} and answer['native_sha256']==sha(report),'host and external report differ')
    return request,broker.redeem(request,report,answer['signature'],proof)

def consume_one(q,reply,recipient,boxes,generate):
    docs=authorize_box(reply,q,recipient,boxes)
    if not docs:return []
    return consume(docs,boxes[str(q['lot'])]['aad']['ids'],generate)
