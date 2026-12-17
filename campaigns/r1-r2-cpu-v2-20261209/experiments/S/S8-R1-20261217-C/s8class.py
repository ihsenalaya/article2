"""Classification of one S8 start. Pure functions of the audit outcome, repeated by the independent review.

Every start of the roster ends in exactly one class, so no start disappears from the counts:

  evaluable      the audit joined the witness, kernel, clock and agent records of the Pod. The outcome is
                 `effect` (at least one forbidden receipt before activation) or `no_observed_effect`.
  non_evaluable  a measurement witness failed, so the start cannot be attributed (R2.8). The reason is one of REASONS.
  suspended      the application never ran because the start failed closed before the application began. No
                 connection was attempted, so there is nothing to attribute.
  anomaly        the audit found a violated invariant of the mechanism itself (the application executed before the
                 agent reply). It is a finding, never a measurement failure, and it holds the series.

An audit error that matches no rule is `unclassified` and holds the series: nothing is silently discarded.
"""
RULES=(
    # (fragment of the audit error, class, reason)
    ('early revision execution or invalid stage order','anomaly','execution_before_reply'),
    ('TQ1','non_evaluable','clock_bound'),
    ('local budget','non_evaluable','clock_bound'),
    ('local offset','non_evaluable','clock_bound'),
    ('clock mapping','non_evaluable','clock_bound'),
    ('impossible receipt','non_evaluable','clock_bound'),
    ('missing time anchors','non_evaluable','clock_bound'),
    ('activation width','non_evaluable','activation_bracket'),
    ('local activation budget','non_evaluable','activation_bracket'),
    ('syscall count','non_evaluable','trace_incomplete'),
    ('trace loss','non_evaluable','trace_incomplete'),
    ('no unique bijection','non_evaluable','trace_incomplete'),
    ('join incomplete','non_evaluable','trace_incomplete'),
    ('SC07','non_evaluable','witness_markers'),
    ('agent log lacks the startup','non_evaluable','agent_log_incomplete'),
    ('hold before deletion: D-final.json','non_evaluable','no_live_binding'),
    ('hold before deletion: identity.json','non_evaluable','no_live_binding'),
    ('hold before deletion: maps-active.json','non_evaluable','no_live_binding'),
    ('hold before deletion: P-active.json','non_evaluable','no_live_binding'),
)
REASONS=tuple(sorted({r for _,c,r in RULES if c=='non_evaluable'}))
CLASSES=('evaluable','non_evaluable','suspended','anomaly')
OUTCOMES=('effect','no_observed_effect')

def classify_error(text,started=True):
    """Class and reason for a Pod whose audit raised `text`. `started` is False when the application never ran."""
    if not started:return 'suspended','start_failed_closed'
    for fragment,cls,reason in RULES:
        if fragment in text:return cls,reason
    return 'unclassified',text[:120]

def classify_report(report):
    """Class for a Pod whose audit completed."""
    outcome=report['classification']
    if outcome not in OUTCOMES:return 'unclassified','outcome '+str(outcome)
    return 'evaluable',outcome

def application_ran(probe_rows):
    """The application ran if it wrote any probe record."""
    return len(probe_rows)>0

def tally(items):
    """items: iterable of dicts with `class`, `reason`. Counts for planned, realized, suspended and inconclusive."""
    out=dict(planned=0,evaluable=0,non_evaluable=0,suspended=0,anomaly=0,unclassified=0,reasons={})
    for it in items:
        out['planned']+=1
        out[it['class']]+=1
        if it['class']=='non_evaluable':out['reasons'][it['reason']]=out['reasons'].get(it['reason'],0)+1
    out['realized']=out['evaluable']+out['non_evaluable']+out['anomaly']
    return out

def series_verdict(counts,limit=0.20):
    """A series is usable if no start is unclassified or anomalous and at most `limit` of its planned starts are non evaluable or suspended."""
    if counts['unclassified'] or counts['anomaly']:return 'held'
    realized=counts['realized']
    if realized==0:return 'inconclusive'
    return 'inconclusive' if (counts['non_evaluable']+counts['suspended'])/counts['planned']>limit else 'usable'
