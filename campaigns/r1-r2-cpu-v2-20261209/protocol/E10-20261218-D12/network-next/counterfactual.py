"""Non-delivering audit of a fourth request. Never receives plaintext, keys, or a release callback."""
import hashlib,json,re
from pathlib import Path
PREMISES=frozenset(('active_D valid_D derived_P enforce platform allocation certificate identity '
 'continuous_chain signature_verified request_fresh possession enrollment authorized_state loss_free heartbeat_fresh attestation_fresh').split())
TIP=frozenset('subject sha256 sequence signature_verified valid authorized_and_compliant authorizationState conformance lossUnknown eventsDroppedSinceLastEvidence'.split())
def canonical(v):
 return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,why):
 if not v:raise ValueError(why)
def digest(v):
 need(type(v) is str and re.fullmatch('[a-f0-9]{64}',v),'invalid digest')
 return v
def check_hash():
 return sha(Path(__file__).read_bytes())
def decide(snapshot,*,require_T):
 # Preconditions, identity, report validity and timeliness are mandatory in both branches.
 f=json.loads(snapshot)
 m=f['premises'];t=f['post_T']
 need(type(require_T) is bool,'invalid comparison')
 need(set(m)==PREMISES and all(type(v)is bool for v in m.values()),'incomplete prerequisites')
 need(set(t)==TIP and digest(t['subject'])==digest(f['subject']),'tip mismatch')
 digest(t['sha256'])
 need(type(t['sequence'])is int and t['sequence']>0 and type(t['eventsDroppedSinceLastEvidence'])is int and
      t['eventsDroppedSinceLastEvidence']==0 and t['lossUnknown'] is False,'loss or incomplete report')
 need(t['signature_verified'] is True and t['valid'] is True and t['authorizationState']=='authorized','inactive or invalid report')
 need(t['conformance'] in ('violation','conform')and
      t['authorized_and_compliant'] is (t['conformance']=='conform'),'ambiguous report')
 return all(m.values()) and (not require_T or t['authorized_and_compliant'])
def compare(*,context,request_bytes,received_sha256,decision_time_s,post_T,premises):
 need(type(request_bytes) is bytes and sha(request_bytes)==digest(received_sha256),'KBS request drift')
 q=json.loads(request_bytes)
 need(request_bytes==canonical(q)and type(q['lot'])is int and q['lot']==4,'fourth canonical request only')
 need(type(decision_time_s)is int and decision_time_s>0,'unanchored time')
 pin=check_hash()
 inp=dict(subject=sha(canonical(context)),request_sha256=received_sha256,evaluator_sha256=pin,
          decision_time_s=decision_time_s,post_T=post_T,premises=premises)
 snapshot=canonical(inp)
 def review(require_T):
  return dict(request_sha256=received_sha256,inputs_sha256=sha(snapshot),evaluator_sha256=pin,
              decision_time_s=decision_time_s,simulation=True,require_T=require_T,
              would_grant=decide(snapshot,require_T=require_T),wrapped=False,delivered=False)
 return dict(replay_with_T=review(True),counterfactual=review(False))
