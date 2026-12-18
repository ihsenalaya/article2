"""One-time key delivery and application adapter. Local test data only."""
from common import *
import model_adapter

def proof_context(bundle,q):
    s=bundle['s']
    return dict(schema='e10-release-cpu-v1',request=digest(q),session_challenge=s['challenge'],
                recipient=digest(s['recipient']),fixture=digest(bundle['fixture']),
                d=s['d_hash'],p=s['p_hash'],signer=digest(s['t_pub']))

def authorize_box(reply,q,recipient,boxes):
    # This branch never touches ciphertext, an unwrap primitive or a model on refusal.
    check(reply['id']==digest(q),'response identity')
    v=reply['verdict']
    permitted=v.get('valid') is True and v.get('authorized_and_compliant') is True
    check(type(reply['delivered']) is bool and reply['delivered']==('wrapped' in reply)==permitted,'inconsistent release')
    if not permitted:return []
    check(v['reason']=='grant','reason')
    batch=q['lot']
    check(type(batch) is int and 1<=batch<=10,'invalid lot')
    box=boxes[str(batch)]
    check(digest(box)==q['box_digest'] and box['aad']['batch']==batch,'ciphertext substitution')
    key=recipient.decrypt(raw(reply['wrapped']),oaep(q))
    data=raw(box['data'])
    docs=json.loads(AESGCM(key).decrypt(data[:12],data[12:],canon(box['aad'])))
    ids=box['aad']['ids']
    check(len(ids)==len(set(ids))==10 and [r['id'] for r in docs]==ids,'wrong documents')
    return docs

def consume(docs,ids,generate):
    """Same application-level contract as H100-R3. A caller supplies the authorized engine."""
    return model_adapter.classify(docs,ids,generate)

def test_engine(prompt):
    # Exercise the actual adapter with a CPU fixture. No tokenizer or model is executed.
    text=prompt.split('Complaint:\n',1)[1].lower()
    choice='C' if 'student' in text or 'tuition' in text else ('A' if 'card' in text else 'B')
    return choice,1,[model_adapter.h0.LABEL_IDS[choice]],0.0

def cpu_outputs(docs,ids):
    results=consume(docs,ids,test_engine)
    # Discard simulated token counts.
    return [dict(id=o['id'],product=o['product'],elapsed_ns=o['elapsed_ns'],generated_tokens=None) for o in results]

def evaluate_chain(s,t):
    check(type(t['report_sequence']) is int and t['report_sequence']>s['report_sequence'],'T.rollback')
    check(t['previous_digest']==s['previous_digest'],'T.chain')
    check(t['loss_unknown'] is False and type(t['dropped']) is int and t['dropped']==0,'T.loss')

def release_ok(v):
    return v.get('valid') is True and v.get('authorized_and_compliant') is True and v.get('reason')=='grant'
