"""Add an audit-only paired replay to an already verified and redacted projection.
The input request is transient. No KBS operation, signing or key handling is possible here.
"""
import copy
from counterfactual import compare,need,check_hash
def enrich(row,canonical_request,pinned_evaluator):
 need(check_hash()==pinned_evaluator,'evaluator drift')
 p=copy.deepcopy(row)
 b=p['broker']
 need('counterfactual' not in p and not {'inputs_sha256','evaluator_sha256'} & set(b),'already annotated')
 need(b['received'] is True and b['lot']==b['sequence']==4 and b['arm']=='guard' and
      b['request_sha256']==b['id']==b['receipt_id']==p['receipt']['id'],'receipt linkage')
 need(b['native_tip']==p['post_T']['sha256'] and b['report_sequence']==p['post_T']['sequence'],'report substitution')
 pair=compare(context=p['context'],request_bytes=canonical_request,received_sha256=b['request_sha256'],
              decision_time_s=b['decision_time_s'],post_T=p['post_T'],premises=p['premises'])
 cf=pair['counterfactual']
 b.update(inputs_sha256=cf['inputs_sha256'],evaluator_sha256=cf['evaluator_sha256'])
 p['counterfactual']=cf
 # Do not change the live outcome if a key was granted or the endpoint failed.
 return p,pair['replay_with_T']
