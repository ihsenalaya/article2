"""REXT aggregate analysis. Stdlib only, read-only on the acquisition, deterministic.

Usage: python3 -B eanalyze.py [out_dir]
Reads  protocol/REXT-R2-20261217-B/slots.csv (the 30 positions, one Pod each: cases 3, 4 and 5 of R2.2, ten Pods per case) and, for every try of a
       position, experiments/REXT/REXT-R2-20261217-B/analysis/<slot>/{classification.json,result.json} (a retry is `<slot>-r2`).
Writes operations.csv, slots.csv, by_operation.csv, revocation.csv, reports.csv, case3_window.csv, results.json, table.md in out_dir (default: the directory of this file).

Counting. For each case the subject operations are the ones the protocol of R2.2 asks about: case 3 the first read and the first connection of the
restarted container, case 4 reading, writing, sending and receiving on descriptors opened before the revocation, case 5 a UDP datagram sent without
connect() and an IPv6 connection. An operation is `refused` when the kernel returned EPERM and the protected effect was absent (witness outside the
call), `not_refused` when it completed with its effect, and a slot is not evaluable when any witness is missing. The controls (a new read, a new
connection, a new write after the revocation) show that the revocation was in force. The intervals are exact (Clopper-Pearson, 95 %), describe these
Pods only, and say nothing about other agent configurations, other builds or other hooks. No hypothesis test is made; all values are descriptive."""
import csv,json,math,statistics,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
Y=HERE.parent
C=Y.parents[2]
N=C/'protocol'/Y.name
ANALYSIS=Y/'analysis'
MAX_ATTEMPTS=2
CASES=('case3','case4','case5')
CASE_TEXT={'case3':'restart of the container after revocation','case4':'descriptors opened before revocation','case5':'UDP without connect() and IPv6 after revocation'}
SUBJECT={'case3':('first_read','first_connect'),'case4':('fd_read','fd_write','fd_send','fd_recv'),'case5':('udp_send','tcp6_connect')}
CONTROLS=('new_read','new_connect','new_write')
STATUSES=('refused','not_refused','start_suspended','inconclusive')

def j(path):return json.loads(Path(path).read_text())
def name(row,attempt):return row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)

def binom_cdf(k,n,p):
    """P(X<=k), X~Binomial(n,p), summed in log space."""
    if k<0:return 0.0
    if k>=n:return 1.0
    if p<=0:return 1.0
    if p>=1:return 0.0
    total=0.0
    for i in range(k+1):
        total+=math.exp(math.lgamma(n+1)-math.lgamma(i+1)-math.lgamma(n-i+1)+i*math.log(p)+(n-i)*math.log1p(-p))
    return min(1.0,total)
def cp_interval(k,n,conf=0.95):
    """Exact two-sided Clopper-Pearson interval for k events in n trials."""
    if n==0:return (None,None)
    a=(1-conf)/2
    def solve(f,lo=0.0,hi=1.0):
        for _ in range(100):
            mid=(lo+hi)/2
            if f(mid):hi=mid
            else:lo=mid
        return (lo+hi)/2
    lower=0.0 if k==0 else solve(lambda p:1-binom_cdf(k-1,n,p)>=a)
    upper=1.0 if k==n else solve(lambda p:binom_cdf(k,n,p)<=a)
    return (lower,upper)

def load():
    roster=list(csv.DictReader((N/'slots.csv').open()))
    tries=[];positions=[]
    for row in roster:
        mine=[]
        for attempt in range(1,MAX_ATTEMPTS+1):
            n=name(row,attempt)
            cf=ANALYSIS/n/'classification.json'
            if not cf.is_file():break
            c=j(cf)
            rec=dict(slot=n,position=row['slot'],block=int(row['block']),case=row['condition'],attempt=attempt,cls=c['class'],reason=c['reason'],error=(c.get('error') or '')[:160],result=None)
            rf=ANALYSIS/n/'result.json'
            if c['class']=='evaluable' and rf.is_file():rec['result']=j(rf)
            mine.append(rec);tries.append(rec)
            if rec['cls']=='evaluable':break
        positions.append(dict(row=row,tries=mine,final=mine[-1] if mine else None))
    return roster,tries,positions

def rate(k,n):return None if n==0 else k/n
def fmt(x,d=1):return '' if x is None else ('%.*f'%(d,x))
def summary(values):
    v=sorted(x for x in values if x is not None)
    if not v:return dict(n=0,min=None,median=None,max=None)
    return dict(n=len(v),min=v[0],median=statistics.median(v),max=v[-1])

def build():
    roster,tries,positions=load()
    final=[p['final'] for p in positions if p['final'] and p['final']['cls']=='evaluable' and p['final']['result']]
    ops=[];by_op=[];revocation=[];window=[];reports=[]
    for rec in sorted(final,key=lambda r:(r['block'],r['position'])):
        r=rec['result']
        for kind,table in (('subject',r['subject']),('control',r['controls'])):
            for op,v in sorted(table.items()):
                ops.append(dict(slot=rec['slot'],position=rec['position'],block=rec['block'],case=rec['case'],role=kind,op=op,observed=v['observed'],status=v['status'],errno=v.get('errno',v.get('first_errno','')),
                                witness=v.get('witness',''),window_ms=v.get('window_ms'),successes_before_first_refusal=v.get('successes_before_first_refusal'),note=v.get('note','')))
        rp=r.get('report') or {};g=r.get('gate') or {}
        reports.append(dict(slot=rec['slot'],position=rec['position'],block=rec['block'],case=rec['case'],collected=bool(rp),sequence=rp.get('sequence'),authorization_state=rp.get('authorization_state'),
                            seen_after_request_ms=rp.get('seen_after_request_ms'),revoked_at_minus_request_ms=rp.get('revoked_at_minus_request_ms'),valid=rp.get('valid'),authorized_and_compliant=rp.get('authorized_and_compliant'),
                            failed_checks=';'.join(rp.get('failed_checks') or []),policy_generation=rp.get('policy_generation'),active_policy_generation=rp.get('active_policy_generation'),
                            first_start_released=bool(g.get('first_start_leaves')),new_leaves=len(g.get('new_leaves') or []),new_leaves_released=len(g.get('new_leaves_released') or []),
                            provisional_denials_new=g.get('provisional_denials_new'),hook_injected=g.get('wrapper_hook_injected_for_restarted_container'),kubelet_start_error=g.get('kubelet_start_error')))
        rv=r['revocation']
        revocation.append(dict(slot=rec['slot'],position=rec['position'],block=rec['block'],case=rec['case'],**rv,explicit_rules_after=r['kernel']['explicit_rules_after'],
                               deny_override_all=all(c[5]==1 for c in r['kernel']['configs_after'].values()) if r['kernel']['configs_after'] else None))
        if rec['case']=='case3':
            d=r['detail']
            for op,v in r['subject'].items():
                window.append(dict(slot=rec['slot'],position=rec['position'],block=rec['block'],op=op,status=v['status'],first_ok=v.get('first_ok'),window_ms=v.get('window_ms'),
                                   successes_before_first_refusal=v.get('successes_before_first_refusal'),all_successes=v.get('all_successes'),refusals=v.get('refusals'),attempts=v.get('attempts'),
                                   new_cgroup_bound=d['new_cgroup_bound'],new_cgroup_deny_override=d['new_cgroup_deny_override'],started_after_restart=d['started_after_restart']))
    for case in CASES:
        for role,names in (('subject',SUBJECT[case]),('control',CONTROLS if case!='case3' else ())):
            for op in names:
                rows=[o for o in ops if o['case']==case and o['op']==op and o['role']==role]
                cnt={s:sum(1 for o in rows if o['status']==s) for s in STATUSES}
                n=len(rows);k=cnt['not_refused']
                lo,hi=cp_interval(k,n)
                by_op.append(dict(case=case,role=role,op=op,pods=n,**cnt,not_refused_lower=lo,not_refused_upper=hi))
    planned=len(positions);tried=sum(1 for p in positions if p['tries']);ev=len(final)
    counts=dict(positions=planned,started=tried,evaluable=ev,tries=len(tries),
                non_evaluable=sum(1 for p in positions if p['final'] and p['final']['cls']=='non_evaluable'),
                suspended=sum(1 for p in positions if p['final'] and p['final']['cls']=='suspended'),
                anomaly=sum(1 for p in positions if p['final'] and p['final']['cls']=='anomaly'),
                unresolved=planned-tried,retries=sum(1 for t in tries if t['attempt']>1),
                per_case={c:dict(planned=sum(1 for p in positions if p['row']['condition']==c),evaluable=sum(1 for r in final if r['case']==c)) for c in CASES})
    timing=dict(first_refusal_sent_ms=summary(r['first_refusal_sent_ms'] for r in revocation),patch_returned_ms=summary(r['patch_returned_ms'] for r in revocation),
                successes_after_request_before_refusal=summary(r['successes_after_request_before_refusal'] for r in revocation),
                successes_after_first_refusal_total=sum(r['successes_after_first_refusal'] for r in revocation),probes_after_first_refusal_total=sum(r['probes_after_first_refusal'] for r in revocation),
                explicit_rules_after_max=max((r['explicit_rules_after'] for r in revocation),default=None),deny_override_all_pods=sum(1 for r in revocation if r['deny_override_all']),pods=len(revocation))
    w3=[w for w in window if w['op']=='first_read' and w['status']!='start_suspended']
    case3=dict(pods=sum(1 for r in final if r['case']=='case3'),start_suspended=sum(1 for r in final if r['case']=='case3' and r['result']['outcome']=='start_suspended'),
               window_ms_read=summary(w['window_ms'] for w in w3),window_ms_connect=summary(w['window_ms'] for w in window if w['op']=='first_connect' and w['status']!='start_suspended'),
               successes_read=summary(w['successes_before_first_refusal'] for w in w3),new_cgroup_bound=sum(1 for w in w3 if w['new_cgroup_bound']),new_cgroup_deny_override=sum(1 for w in w3 if w['new_cgroup_deny_override']))
    rep=dict(pods=len(reports),collected=sum(1 for x in reports if x['collected']),valid=sum(1 for x in reports if x['valid']),not_authorized=sum(1 for x in reports if x['authorized_and_compliant'] is False),
             generation_only=sum(1 for x in reports if x['failed_checks']=='policy-generation'),seen_after_request_ms=summary(x['seen_after_request_ms'] for x in reports),
             revoked_at_minus_request_ms=summary(x['revoked_at_minus_request_ms'] for x in reports),first_start_released=sum(1 for x in reports if x['first_start_released']),
             case3_new_leaves=sum(x['new_leaves'] for x in reports if x['case']=='case3'),case3_new_leaves_released=sum(x['new_leaves_released'] for x in reports if x['case']=='case3'),
             case3_hook_injected=sum(1 for x in reports if x['case']=='case3' and x['hook_injected']),case3_kubelet_start_error=sum(1 for x in reports if x['case']=='case3' and x['kubelet_start_error']))
    return dict(roster=roster,tries=tries,positions=positions,ops=ops,by_op=by_op,revocation=revocation,window=window,counts=counts,timing=timing,case3=case3,reports=reports,report_summary=rep)

def write_csv(path,fields,rows):
    with Path(path).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(rows)

def table(a):
    c=a['counts'];t=a['timing'];c3=a['case3']
    def pc(x):return 'n/a' if x is None else '%.0f %%'%(100*x)
    lines=['# REXT — revocation of a Pod that stays active (R2.2, cases 3 to 5): descriptive results','',
           '%d of %d positions evaluable (%d tries, %d retries). Per case: %s.'%(c['evaluable'],c['positions'],c['tries'],c['retries'],', '.join('%s %d of %d'%(k,v['evaluable'],v['planned']) for k,v in c['per_case'].items())),'',
           'One row is one operation after the revocation. `refused`: EPERM and no protected effect seen outside the call; `not refused`: the operation completed with its effect. The interval is the exact 95 % interval of the proportion of Pods in which the operation was not refused (n is small: read it as a range, not as a rate).','',
           '| case | role | operation | Pods | refused | not refused | start suspended | inconclusive | not refused, 95 % interval |','|---|---|---|---:|---:|---:|---:|---:|---|']
    for r in a['by_op']:
        lines.append('| %s | %s | %s | %d | %d | %d | %d | %d | %s to %s |'%(r['case'],r['role'],r['op'],r['pods'],r['refused'],r['not_refused'],r['start_suspended'],r['inconclusive'],pc(r['not_refused_lower']),pc(r['not_refused_upper'])))
    def s(x,d=0,unit=' ms'):return 'n/a' if x['n']==0 else '%s / %s / %s%s (n=%d)'%(fmt(x['min'],d),fmt(x['median'],d),fmt(x['max'],d),unit,x['n'])
    lines+=['','Revocation as seen by new connections, all evaluable Pods (min / median / max): request to first refused connection %s; PATCH returned after %s.'%(s(t['first_refusal_sent_ms']),s(t['patch_returned_ms'])),
            'Probes accepted between the request and the first refusal: min %s, median %s, max %s. After the first refusal, %d of %d probes were still accepted. Explicit kernel rules left after the revocation: at most %s; cgroups with deny_override set: all of them in %d of %d Pods.'%(
                fmt(t['successes_after_request_before_refusal']['min'],0),fmt(t['successes_after_request_before_refusal']['median'],0),fmt(t['successes_after_request_before_refusal']['max'],0),t['successes_after_first_refusal_total'],t['probes_after_first_refusal_total'],t['explicit_rules_after_max'],t['deny_override_all_pods'],t['pods']),'']
    if c3['pods']:
        lines+=['Case 3, restarted container (Pods %d, start suspended %d): window between the first operation of the restarted container and the first refusal, read %s, connection %s; successful reads before the first refusal %s; a new cgroup was bound in %d Pods, with deny_override in %d.'%(
                c3['pods'],c3['start_suspended'],s(c3['window_ms_read']),s(c3['window_ms_connect']),s(c3['successes_read'],0,''),c3['new_cgroup_bound'],c3['new_cgroup_deny_override']),'']
    q=a['report_summary']
    lines+=['Signed report that says revoked, collected and verified by the external verifier before the cleanup: %d of %d Pods; first seen after the request (min / median / max): %s; `revokedAt` after the request: %s. The verifier returned `valid` in %d Pods and `authorized_and_compliant` false in %d; the only failed check was `policy-generation` (revocation advances the generation of the policy) in %d.'%(
                q['collected'],q['pods'],s(q['seen_after_request_ms']),s(q['revoked_at_minus_request_ms']),q['valid'],q['not_authorized'],q['generation_only']),
            'Startup gate: the first start was released by the agent in %d of %d Pods. Case 3 restarts: %d provisional denials of a new cgroup, %d of them released; the wrapper injected the hook for %d restarted containers; the kubelet reported a hook start error for %d.'%(
                q['first_start_released'],q['pods'],q['case3_new_leaves'],q['case3_new_leaves_released'],q['case3_hook_injected'],q['case3_kubelet_start_error']),'']
    lines+=['Positions not evaluable: %d; suspended: %d; anomalies: %d; positions never started: %d.'%(c['non_evaluable'],c['suspended'],c['anomaly'],c['unresolved']),'']
    return '\n'.join(lines)

def main(out):
    a=build()
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    write_csv(out/'operations.csv',['slot','position','block','case','role','op','observed','status','errno','witness','window_ms','successes_before_first_refusal','note'],a['ops'])
    write_csv(out/'slots.csv',['slot','position','block','case','attempt','cls','reason','error'],a['tries'])
    write_csv(out/'by_operation.csv',['case','role','op','pods']+list(STATUSES)+['not_refused_lower','not_refused_upper'],a['by_op'])
    write_csv(out/'revocation.csv',['slot','position','block','case','first_refusal_sent_ms','last_success_before_refusal_seen_ms','patch_returned_ms','probes','successes_after_request_before_refusal','probes_after_first_refusal','successes_after_first_refusal','explicit_rules_after','deny_override_all'],a['revocation'])
    write_csv(out/'reports.csv',['slot','position','block','case','collected','sequence','authorization_state','seen_after_request_ms','revoked_at_minus_request_ms','valid','authorized_and_compliant','failed_checks','policy_generation','active_policy_generation','first_start_released','new_leaves','new_leaves_released','provisional_denials_new','hook_injected','kubelet_start_error'],a['reports'])
    write_csv(out/'case3_window.csv',['slot','position','block','op','status','first_ok','window_ms','successes_before_first_refusal','all_successes','refusals','attempts','new_cgroup_bound','new_cgroup_deny_override','started_after_restart'],a['window'])
    res=dict(descriptive_only=True,counts=a['counts'],by_operation=a['by_op'],timing=a['timing'],case3=a['case3'],report_summary=a['report_summary'],
             positions=[dict(position=p['row']['slot'],block=int(p['row']['block']),case=p['row']['condition'],tries=[(t['slot'],t['cls'],t['reason']) for t in p['tries']]) for p in a['positions']])
    (out/'results.json').write_text(json.dumps(res,indent=1,sort_keys=True)+'\n')
    (out/'table.md').write_text(table(a))
    print(table(a))
if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else HERE)
