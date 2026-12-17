"""Classification of one REXT slot (a Pod, one revocation). Pure functions of the audit outcome, repeated by the independent review.

Every slot ends in exactly one class, so no slot leaves the counts:

  evaluable      the decision was active and its rules were in the kernel tables, every baseline operation succeeded, the first refusal of a new
                 connection after the request was observed, and every operation of the case has a recorded result and a witness. An operation that the
                 kernel does not refuse after the revocation is a FINDING reported in the results; it does not make a slot non evaluable.
  non_evaluable  a precondition or a witness failed, so the operations cannot be attributed to the expected policy. The reason is one of REASONS.
  suspended      the slot stopped before the first operation (the Pod or its first policy never became active). No operation was run.
  anomaly        the mechanism contradicts itself (the agent or the Pod was replaced during the series of generations). It is a finding and holds the series.

An audit error that matches no rule is `unclassified` and holds the series: nothing is silently discarded."""
RULES=(
    ('incomplete slot','non_evaluable','slot_incomplete'),
    ('agent changed during the slot','anomaly','agent_replaced'),
    ('pod changed during the slot','anomaly','pod_replaced'),
    ('generation not active','non_evaluable','generation_not_active'),
    ('rule tables differ from the policy','non_evaluable','rules_not_confirmed'),
    ('baseline failed','non_evaluable','baseline_failed'),
    ('revocation not confirmed','non_evaluable','revocation_not_confirmed'),
    ('operation results missing','non_evaluable','operations_missing'),
    ('witness missing','non_evaluable','witness_missing'),
    ('hold before deletion','non_evaluable','export_missing'),
    ('FileNotFoundError','non_evaluable','export_missing'),
)
REASONS=tuple(sorted({r for _,c,r in RULES if c=='non_evaluable'}))
CLASSES=('evaluable','non_evaluable','suspended','anomaly')
OUTCOMES=('complete','start_suspended')

def classify_error(text,started=True):
    """Class and reason for a slot whose audit raised `text`. `started` is False when no operation ran."""
    if not started:return 'suspended','start_failed'
    for fragment,cls,reason in RULES:
        if fragment in text:return cls,reason
    return 'unclassified',text[:120]

def classify_report(report):
    if report.get('outcome') not in OUTCOMES:return 'unclassified','outcome '+str(report.get('outcome'))
    return 'evaluable','complete'

def started(rows):
    """The slot started if the client wrote at least one operation result."""
    return any(r.get('kind')=='op' for r in rows)
grid_started=started

def tally(items):
    out=dict(planned=0,evaluable=0,non_evaluable=0,suspended=0,anomaly=0,unclassified=0,reasons={})
    for it in items:
        out['planned']+=1
        out[it['class']]+=1
        if it['class']=='non_evaluable':out['reasons'][it['reason']]=out['reasons'].get(it['reason'],0)+1
    out['realized']=out['evaluable']+out['non_evaluable']+out['anomaly']
    return out

def block_verdict(counts,limit=0.20):
    """A block is usable if no slot is unclassified or anomalous and at most `limit` of its planned slots are non evaluable or suspended."""
    if counts['unclassified'] or counts['anomaly']:return 'held'
    if counts['realized']==0:return 'inconclusive'
    return 'inconclusive' if (counts['non_evaluable']+counts['suspended'])/counts['planned']>limit else 'usable'
