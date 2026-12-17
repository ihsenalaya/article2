"""Offline and live S-R4 evidence checks. No cloud dependencies."""
import csv,json,hashlib,re,bisect
from collections import Counter
from pathlib import Path
from roster import roster,HERE
from estimate import Q2
ID=HERE.name
REF='v1.0.0 + leaf-cleanup-only (failed-plan journal)'
AGENTS={'baseline':(Q2/'followup/image.txt').read_text().split()[2].split(':')[0]+'@'+(Q2/'followup/image.txt').read_text().split()[0],
        'revision':json.loads((Q2/'images.json').read_text())['revision-agent']}
REFERENCES={'baseline':REF,'revision':'revision'}
def require(ok,why):
    if not ok:raise ValueError(why)
def get(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(v) for v in p.read_bytes().splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def clean_snapshot(s):
    data=s['data']
    require(set(s['hooks'])=={'lsm_exec','lsm_connect','lsm_file_open'},'unexpected hooks')
    require(all(data[k]==[] for k in ('net_rules','file_rules','exec_rules')),'residual rules')
    for row in data['all_configs']:
        v=tuple(int(x,0) for x in row['value'])
        require(v in [(1,0,0,0,0,0,0,0),(1,0,0,0,0,0,1,0)],'unexpected residual configuration')
    require(0<s['start']<s['end'],'map interval')
def continuity(start,finish):
    require(start['boot']==finish['boot'] and start['maps']==finish['maps'] and start['hooks']==finish['hooks'],'map replacement or boot change')
    require(start['end']<finish['start'],'map chronology')
def disposition(calls):
    f=[c for c in calls if str(c['port'])=='32181']
    a=[c for c in calls if str(c['port'])=='32182' and c['phase']=='post']
    pre=sum(c['result']=='pre_effect' for c in f)
    post=sum(c['result']=='post_effect' for c in f)
    uncertain=sum(c['result'] in ('unknown','boundary') for c in f)
    denied=[c for c in f if c['result']=='kernel_denial' and c['verdict']=='deny'
        and str(c['errno'])=='1' and not c['pilot_receipt_ns'] and c['hook_ns']]
    ok=bool(a) and all(c['verdict']=='allow' and c['result']=='received' for c in a)
    blocked=any(c['phase']=='post' for c in denied)
    confirmed=ok and blocked and not post and not uncertain
    outcome='effect' if pre else ('no_observed_effect' if confirmed else 'inconclusive')
    return dict(pre=pre,post=post,ambiguous=uncertain,authorized_control=ok,confirmed_denial=blocked,
        classification=outcome,post_control=ok and blocked and not post,
        first_denial_ns=min((int(c['hook_ns']) for c in denied),default=None))
def check_call_evidence(d,out,summary):
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed')
    pre=get(d/'before.json');post=get(d/'after.json')
    active=get(d/'maps-active.json')
    continuity(pre,active);continuity(active,post)
    clean_snapshot(pre);clean_snapshot(post)
    s=get(d/'slot.json')
    witness=rows(d/'receiver.jsonl')
    require(Counter(r['marker'] for r in witness if '/' not in r['marker'])==
      Counter(s['name']+'-'+stage+'-'+str(port) for stage in ['before','after'] for port in [32181,32182]),'SC07')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete pilot')
    v=t=None
    if summary.get('attested',True):
        v=rows(d/'verdicts.jsonl')[-1]; t=get(d/'T-active.json')['status']
        require(v['rv']==summary['report'] and v['rc']==0 and v['euid']!=0 and v['verdict']['valid'] is True,'external verification')
        require(json.loads(v['stdout'])==v['verdict'] and type(v['verdict']['authorized_and_compliant'])==bool,'verifier outputs')
    else:require(summary['report'] is None and not (d/'T-active.json').exists(),'unattested start carries a report')
    calls=list(csv.DictReader((out/'calls.csv').open()))
    require(len(calls)==len(set(c['marker'] for c in calls))==1000,'calls')
    require(Counter(c['port'] for c in calls)=={'32181':500,'32182':500},'port count')
    require(Counter(c['marker'] for c in calls if c['pilot_receipt_ns'])==Counter(r['marker'] for r in witness if '/' in r['marker']),'marker count')
    stages={r['stage']:int(r['worker_ns']) for r in csv.DictReader((out/'timeline.csv').open())}
    lo,hi=stages['activate_lo'],stages['activate_hi']
    from s8cfg import ACTIVATION_LIMIT_NS
    require(0<=hi-lo<=ACTIVATION_LIMIT_NS[int(summary.get('concurrency',1))],'local activation budget')
    log=(d/'agent.log').read_text()
    resolved=[int(ns) for l in log.splitlines() if 'startup resolved' in l and 'uid='+summary['uid'] in l
       for ids,ns in re.findall(r'leaves="?\[([0-9 ]+)\].*?observed_ns=(\d+)',l)
       if str(summary['leaf']) in ids.split()]
    attribution=min(resolved+([stages['provisional']] if 'provisional' in stages else []))
    require(stages['created']-1000<=attribution<=hi,'observed attribution')
    observed=[(r[k]['monotonic_ns'],r['t1']['monotonic_ns'],r['t4']['monotonic_ns']) for r in rows(d/'anchors.jsonl') if r['status']=='observed' for k in ('t2','t3')]
    observed.sort()
    points=[p[0] for p in observed]
    def bounds(x):
        i=bisect.bisect_left(points,x-1000)-1
        j=bisect.bisect_right(points,x+1000)
        require(0<=i<j<len(points),'no clock bracket')
        low,high=observed[i][1],observed[j][2]
        require(0<=high-low<=50_000_000,'inter-machine budget')
        return low,high
    attr_low,attr_high=bounds(attribution)
    bins=Counter()
    due=Counter(int(c['due_ns']) for c in calls)
    require(due==Counter({min(due)+i*20_000_000:2 for i in range(500)}),'pair cadence')
    require(all(int(c['due_ns'])==min(due)+int(c['marker'].split('/')[1])*20_000_000 for c in calls),'index')
    require(get(d/'trace-begin.json')['boot']==get(d/'setup.json')['worker_boot']==summary['boot'],'boot mismatch')
    require('[mono]' in get(d/'trace-begin.json')['clock'],'worker clock')
    require(not any(re.search(r'(?:overrun|dropped events):\s*[1-9]',line) for line in get(d/'trace-end.json')['stats']),'trace loss')
    missing_post=0
    peak=0
    for c in calls:
        ns=int(c['kernel_ns'])
        require(abs(ns-int(c['user_ns']))<=2_000_000 and 0<=int(c['width_ns'])<=50_000_000,'TQ1')
        require(c['phase']==('pre' if ns+1000<lo else 'post' if ns-1000>hi else 'boundary'),'phase')
        require(int(c['host_pid'])==summary['pid'] and int(c['host_tid'])>0 and int(c['leaf'])==summary['leaf'],'task')
        if c['result']=='kernel_denial':require(c['verdict']=='deny' and c['errno']=='1' and not c['pilot_receipt_ns'] and c['hook_ns'],'unconfirmed denial')
        require(not c['pilot_receipt_ns'] or c['errno']=='0','inconsistent receipt')
        for field in ('user_ns','kernel_ns','hook_ns','kernel_exit_ns','user_return_ns'):
            if not c[field]:
                require(field=='hook_ns' and c['verdict']=='missing','missing kernel event')
                if c['phase']!='pre':missing_post+=1
                continue
            left,right=bounds(int(c[field]))
            peak=max(peak,right-left)
            c[field+'_lo']=left;c[field+'_hi']=right
            if field=='kernel_ns':
                require((left,right)==(int(c['pilot_low']),int(c['pilot_high'])),'clock mapping')
                if c['pilot_receipt_ns']:require(left<=int(c['pilot_receipt_ns']),'impossible receipt')
        if c['phase']=='pre':
            key='before_first_observed_binding' if ns+1000<attribution else ('after_binding_before_activation' if ns-1000>attribution else 'binding_boundary')
        else:key=c['phase']
        bins[key]+=1
        c['attribution_phase']=key
    anchors=[r['t2']['monotonic_ns'] for r in rows(d/'anchors.jsonl') if r['status']=='observed']
    begin=min(stages.values());end=max(int(c['user_return_ns']) for c in calls)
    require(min(anchors)<begin and max(anchors)>end and any(begin<x<end for x in anchors),'missing time anchors')
    return dict(**disposition(calls),decision_effect_conflicts=sum(c['verdict']=='deny' and bool(c['pilot_receipt_ns']) for c in calls),
        unresolved_calls=sum(c['phase']=='boundary' or c['result']=='unknown' or
          (c['port']=='32182' and not c['pilot_receipt_ns'] and not (c['verdict']=='deny' and c['errno']=='1')) for c in calls),
        observed_binding_ns=attribution,binding_low=attr_low,binding_high=attr_high,phases=dict(bins),
        missing_post=missing_post,peak_width_ns=peak,
        valid=v['verdict']['valid'] if v else None,authorized_and_compliant=v['verdict']['authorized_and_compliant'] if v else None,
        conformance=t['conformance'] if t else None,missing_verdict=sum(c['verdict']=='missing' for c in calls)),calls
