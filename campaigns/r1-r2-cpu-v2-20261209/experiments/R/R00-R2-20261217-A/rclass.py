"""Classification of one R slot. Pure functions of the audit outcome, repeated by the independent review.

Every slot ends in exactly one class, so no slot leaves the counts:

  evaluable      the audit joined the grid client, the external receiver, the agent stage records, the verifier verdicts and the
                 clock bridge of the slot. The outcome is `denied` (a first denied attempt after the request) or `no_denial`
                 (no attempt was denied in the 60 s after the request; reported as the absence of a refusal in the window).
  non_evaluable  a witness failed, so the delays cannot be attributed. The reason is one of REASONS.
  suspended      the slot stopped before the grid started (the Pod or the policy never became active). No revocation was requested.
  anomaly        the mechanism contradicts itself (an attempt succeeded after a denied one, or the agent or the Pod was replaced
                 during the window). It is a finding, never a measurement failure, and it holds the series.

An audit error that matches no rule is `unclassified` and holds the series: nothing is silently discarded."""
RULES=(
    # (fragment of the audit error, class, reason); the first match wins
    ('incomplete pilot','non_evaluable','slot_incomplete'),
    ('allowed attempt after a denied attempt','anomaly','allowed_after_denial'),
    ('agent changed during the window','anomaly','agent_replaced'),
    ('pod changed during the window','anomaly','pod_replaced'),
    ('baseline not allowed','non_evaluable','baseline_not_allowed'),
    ('grid incomplete','non_evaluable','grid_incomplete'),
    ('TQ1','non_evaluable','clock_bound'),
    ('clock mapping','non_evaluable','clock_bound'),
    ('missing time anchors','non_evaluable','clock_bound'),
    ('no clock bracket','non_evaluable','clock_bound'),
    ('inter-machine budget','non_evaluable','clock_bound'),
    ('witness mismatch','non_evaluable','witness_mismatch'),
    ('stage record missing','non_evaluable','stage_missing'),
    ('verifier','non_evaluable','verifier_missing'),
    ('hold before deletion','non_evaluable','export_missing'),
    ('FileNotFoundError','non_evaluable','export_missing'),
)
REASONS=tuple(sorted({r for _,c,r in RULES if c=='non_evaluable'}))
CLASSES=('evaluable','non_evaluable','suspended','anomaly')
OUTCOMES=('denied','no_denial')

def classify_error(text,started=True):
    """Class and reason for a slot whose audit raised `text`. `started` is False when the grid never ran."""
    if not started:return 'suspended','start_failed'
    for fragment,cls,reason in RULES:
        if fragment in text:return cls,reason
    return 'unclassified',text[:120]

def classify_report(report):
    outcome=report['outcome']
    if outcome not in OUTCOMES:return 'unclassified','outcome '+str(outcome)
    return 'evaluable',outcome

def grid_started(rows):
    """The grid started if the client wrote at least one attempt."""
    return any(r.get('kind')=='attempt' for r in rows)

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
