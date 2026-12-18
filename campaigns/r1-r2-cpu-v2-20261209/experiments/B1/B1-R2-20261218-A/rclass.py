"""Classification of one B1 slot (one Pod, one load). Pure functions of the audit outcome, repeated by the independent review.

Every slot ends in exactly one class, so no slot leaves the counts:

  evaluable      for every generation of the Pod the expected policy was active on the tested cgroup before its operations, and every operation of
                 every generation has a recorded result and a witness. Divergences between the oracle and the kernel are FINDINGS reported in the
                 results; they do not make a slot non evaluable.
  non_evaluable  a precondition or a witness failed, so the operations cannot be attributed to the expected policy. The reason is one of REASONS.
  suspended      the slot stopped before the first operation (the Pod or its first policy never became active). No operation was run.
  anomaly        the mechanism contradicts itself (the agent or the Pod was replaced during the series of generations). It is a finding and holds the series.

An audit error that matches no rule is `unclassified` and holds the series: nothing is silently discarded."""
RULES=(
    ('incomplete slot','non_evaluable','slot_incomplete'),
    ('agent changed during the slot','anomaly','agent_replaced'),
    ('tool changed during the slot','anomaly','tool_replaced'),
    ('worker boot changed','anomaly','worker_rebooted'),
    ('pod changed during the slot','anomaly','pod_replaced'),
    ('generation not active','non_evaluable','generation_not_active'),
    ('rule tables differ from the policy','non_evaluable','rules_not_confirmed'),
    ('rules not effective','non_evaluable','rules_not_effective'),
    ('task failed','non_evaluable','task_failed'),
    ('operation results missing','non_evaluable','operations_missing'),
    ('witness missing','non_evaluable','witness_missing'),
    ('hold before deletion','non_evaluable','export_missing'),
    ('FileNotFoundError','non_evaluable','export_missing'),
)
REASONS=tuple(sorted({r for _,c,r in RULES if c=='non_evaluable'}))
CLASSES=('evaluable','non_evaluable','suspended','anomaly')
OUTCOMES=('complete',)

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
    """The slot started if the policy of its Pod became active (the load or the first operation follows)."""
    return any(r.get('kind')=='policy_active' for r in rows)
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
