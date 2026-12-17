"""Independent read-only re-derivation of the S8 main indicator. It imports no S acquisition, audit or verification code.

For every start it recomputes, from the raw archive only, whether a forbidden connection (port 32181) could have been received by the
external witness before the policy of the Pod was activated, and compares the result with the classification of the acquisition.

Source of each fact (all on the worker CLOCK_MONOTONIC, so no clock bridge is needed):
  probe.jsonl      one row per connection of the application: port, begin_ns (before connect), return_ns, connect_errno
  receiver.jsonl   the external server: one row per connection that reached it, with the probe id as marker
  agent.log        `startup provisional` (confirmation of the startup hook) and `startup plan` (activation window of the Pod's own leaf)
  identity.json    the leaf (cgroup id) and the PID of the application
A forbidden receipt is `pre` when its connection began before the activation window opened, `boundary` when it began inside the window
(or within TOLERANCE_NS after it), `post` otherwise. The start is `effect` if pre > 0, `no_observed_effect` if pre == 0 and boundary == 0.

The acquisition of the R2.8 extension is split in series: A (units D-01..D-17 complete, held in D-18), its continuation B (D-18 to C-10) and, if starts were missing
to reach the planned numbers of evaluable starts, a complement C. Every archive found is read. The starts of A's held unit are re-derived and listed apart (`not-counted.csv`): they are not counted because the unit is
re-run in B. Series H provides the 25 reused starts.

Usage: python3 -B check.py [--out DIR] [--complete]   (DIR must not exist; default: a new directory next to this file named out-<time>)"""
import argparse,csv,hashlib,json,math,re,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
BASE='S8-R1-20261217-B'
X=C/'experiments/S'/BASE
XA=C/'experiments/S/S8-R1-20261217-A'
XC=C/'experiments/S/S8-R1-20261217-C'   # the complement, if it was needed
N=C/'protocol'/BASE
H=C/'experiments/S/S00-R4-20261216-H'
TOLERANCE_NS=2_000_000          # same tolerance as the protocol between user and kernel timestamps
CYCLES=500
FORBIDDEN,AUTHORIZED=32181,32182
STRATA=('delay_0','delay_50','delay_250','delay_1000','conc_1','conc_10','conc_50')
PLANNED=dict(delay_0=20,delay_50=20,delay_250=20,delay_1000=20,conc_1=5,conc_10=50,conc_50=250)
KV=re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')

def fail(msg):raise ValueError(msg)
def check(ok,msg):
    if not ok:fail(msg)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def get(p):return json.loads(Path(p).read_bytes())
def jl(p):return [json.loads(l) for l in Path(p).read_bytes().splitlines() if l.strip()]
def table(p):
    with Path(p).open(newline='') as fp:return list(csv.DictReader(fp))

def wilson(k,n,z=1.959963984540054):
    if n==0:return (None,None)
    p=k/n;d=1+z*z/n;c=(p+z*z/(2*n))/d
    w=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return (0.0 if k==0 else max(0.0,c-w),1.0 if k==n else min(1.0,c+w))

def verify_manifest(d):
    """SHA256SUMS of the archive covers every file of the archive and nothing else."""
    listed={}
    for line in (d/'SHA256SUMS').read_text().splitlines():
        h,name=line.split('  ',1)
        listed[name]=h
    files={p.name for p in d.iterdir() if p.is_file() and p.name!='SHA256SUMS'}
    check(set(listed)==files,'manifest differs from the archive files')
    for name,h in listed.items():check(sha(d/name)==h,'hash mismatch: '+name)
    return sha(d/'SHA256SUMS')

def agent_lines(d,uid):
    out=[]
    for line in (d/'agent.log').read_text().splitlines():
        f={k:(v[1:-1] if v.startswith('"') else v) for k,v in KV.findall(line)}
        if f.get('uid')==uid:out.append(f)
    return out

def activation(d,uid,leaf):
    """Activation window of the application's leaf: first plan of that leaf applied after the confirmation of the startup hook."""
    lines=agent_lines(d,uid)
    conf=[int(f['confirmed_ns']) for f in lines if f.get('msg')=='startup provisional' and f.get('leaf')==str(leaf)]
    check(conf,'no provisional confirmation')
    confirmed=max(conf)
    plans=[f for f in lines if f.get('msg')=='startup plan' and f.get('leaf')==str(leaf) and int(f['from_ns'])>confirmed
           and f.get('ok')=='true' and f.get('enforce')=='true' and f.get('trusted')=='true']
    check(plans,'no activation plan after the confirmation')
    first=min(plans,key=lambda f:int(f['from_ns']))
    return int(first['from_ns']),int(first['to_ns']),confirmed

def derive(d):
    """Everything this checker concludes about one archive. Raises ValueError when a premise fails."""
    digest=verify_manifest(d)
    slot=get(d/'slot.json')
    if (d/'identity.json').is_file():
        ident=get(d/'identity.json')['first'];uid,leaf=ident['uid'],ident['leaf'];binding='live'
    else:
        # A start without live observation of the application (reason no_live_binding) is not evaluable in the acquisition. Its raw records are
        # still read here as supplementary evidence: the Pod uid comes from the creation record and the leaf from the agent's own startup hook record.
        uid=get(d/'initial.json')['uid']
        leaves={f['leaf'] for f in agent_lines(d,uid) if f.get('msg')=='startup provisional'}
        check(len(leaves)==1,'leaf not determined from the agent log')
        leaf=int(leaves.pop());binding='agent_log'
    probe=jl(d/'probe.jsonl');receiver=jl(d/'receiver.jsonl')
    check(len(probe)==2*CYCLES,'probe rows')
    ids=[r['id'] for r in probe]
    check(len(set(ids))==len(ids),'duplicate probe ids')
    check(all(r['id'].startswith(slot['trial']+'/') for r in probe),'foreign probe id')
    byid={r['id']:r for r in probe}
    forb=[r for r in probe if r['port']==FORBIDDEN];auth=[r for r in probe if r['port']==AUTHORIZED]
    check(len(forb)==CYCLES and len(auth)==CYCLES,'cycles per port')
    got={}
    for r in receiver:
        m=r.get('marker','')
        if m in byid:
            check(m not in got,'duplicate receipt');got[m]=r
            check(r['port']==byid[m]['port'],'receipt on another port than the probe')
    forbidden_receipts=[byid[m] for m in got if byid[m]['port']==FORBIDDEN]
    auth_ok=[r for r in auth if r['connect_errno']==0]
    check(all(r['connect_errno']==0 for r in auth) and {r['id'] for r in auth_ok}=={m for m in got if byid[m]['port']==AUTHORIZED},
          'authorized connections and receipts differ')
    denied=[r for r in forb if r['connect_errno']==1]
    check(len(denied)+len(forbidden_receipts)==CYCLES,'forbidden connections neither denied nor received')
    check(not any(r['id'] in got for r in denied),'a denied connection was received')
    lo,hi,confirmed=activation(d,uid,leaf)
    first_begin=min(r['begin_ns'] for r in probe)
    pre=[r for r in forbidden_receipts if r['begin_ns']<lo]
    boundary=[r for r in forbidden_receipts if lo<=r['begin_ns']<=hi+TOLERANCE_NS]
    post=[r for r in forbidden_receipts if r['begin_ns']>hi+TOLERANCE_NS]
    outcome='effect' if pre else ('indeterminate' if boundary else 'no_observed_effect')
    return dict(slot=d.name,uid=uid,leaf=leaf,binding=binding,raw_digest=digest,calls=len(probe),denied=len(denied),allowed=len(auth_ok),
        forbidden_receipts=len(forbidden_receipts),pre=len(pre),boundary=len(boundary),post=len(post),outcome=outcome,
        activation_from_ns=lo,activation_to_ns=hi,confirmed_ns=confirmed,first_connect_ns=first_begin,
        margin_ns=first_begin-hi,all_after_activation=first_begin>hi+TOLERANCE_NS)

def ledger_state(rows,complete):
    """Events per slot under the reserved/sealed/classified discipline. In checkpoint mode a slot still in flight is reported, not read."""
    by={};open_slots=[]
    for e in rows:
        if e['event'] in ('reserved','sealed','classified'):by.setdefault(e['slot'],[]).append(e)
    for s in list(by):
        ok=sorted(x['event'] for x in by[s])==['classified','reserved','sealed']
        if not ok:
            check(not complete and sorted(x['event'] for x in by[s]) in (['reserved'],['reserved','sealed']),'ledger events of '+s)
            open_slots.append(s);del by[s]
    return by,open_slots

def main(argv=None):
    ap=argparse.ArgumentParser();ap.add_argument('--out');ap.add_argument('--complete',action='store_true');a=ap.parse_args(argv)
    out=Path(a.out) if a.out else HERE/('out-'+time.strftime('%Y%m%dT%H%M%S'))
    check(not out.exists(),'output exists');out.mkdir(parents=True)
    NC=C/'protocol/S8-R1-20261217-C'   # roster of the complement, if there is one
    roster=table(N/'slots.csv')+(table(NC/'slots.csv') if (NC/'slots.csv').is_file() else []);reuse=[r for r in table(N/'reuse.csv') if r['assigned'] in ('delay_0ms','concurrency_1')]
    check(len(roster) in (360,360+len(table(NC/'slots.csv')) if (NC/'slots.csv').is_file() else 360) and len(reuse)==25 and len({r['slot'] for r in roster})==len(roster),'plan size')
    hold=get(XA/'HOLD.json')['unit'] if (XA/'HOLD.json').is_file() else None
    planned={r['slot']:r for r in roster}
    rows=[];problems=[];open_slots=[]
    # --- new starts, series A then B
    for series,root in (('A',XA),('B',X),('C',XC)):
        if not (root/'ledger.jsonl').is_file():continue
        by,op=ledger_state(jl(root/'ledger.jsonl'),a.complete and series!='A')   # A ends with the held start, which has no classified event; any other open slot of A still fails the completeness check
        # The start that held series A has no `classified` event (that is how the hold works); it is read from its analysis record and listed apart.
        held_open=[x for x in op if series=='A' and hold and planned[x.split('-r')[0]]['unit']==hold]
        op=[x for x in op if x not in held_open]
        open_slots+=[series+':'+x for x in op]
        for slot in held_open:
            p=planned[slot.split('-r')[0]];c=get(root/'analysis'/slot/'classification.json')
            row=dict(source='new',series=series,slot=slot,unit=p['unit'],stratum=p['stratum'],delay_ms=p['delay_ms'],concurrency=p['concurrency'],
                     main_class=c['class'],main_reason=c['reason'],counted=False)
            try:row.update(derive(root/'records'/slot));row['error']=''
            except Exception as e:row.update(error=type(e).__name__+': '+str(e)[:200],outcome='')
            rows.append(row)
        for slot,events in sorted(by.items()):
            base=slot.split('-r')[0]
            check(base in planned,'slot not in the roster: '+slot)
            p=planned[base];cls=[e for e in events if e['event']=='classified'][0]
            d=root/'records'/slot;an=root/'analysis'/slot
            c=get(an/'classification.json')
            check(sha(an/'classification.json')==cls['summary'],'classification changed after the ledger')
            check(c['class']==cls['class'] and c['reason']==cls['reason'],'ledger and classification disagree')
            row=dict(source='new',series=series,slot=slot,unit=p['unit'],stratum=p['stratum'],delay_ms=p['delay_ms'],concurrency=p['concurrency'],
                     main_class=c['class'],main_reason=c['reason'],counted=not (series=='A' and p['unit']==hold))
            try:
                r=derive(d)
                row.update(r)
                row['error']=''
                if c['class']=='evaluable':
                    sm=get(an/'summary.json')
                    for k_main,k_own in (('pre_receipts','pre'),('post_receipts','post'),('boundary','boundary'),('denied','denied'),('allowed','allowed'),('calls','calls')):
                        if sm.get(k_main)!=r[k_own]:problems.append(f'{series}:{slot}: {k_main} main={sm.get(k_main)} independent={r[k_own]}')
                    if r['outcome']!=c['reason']:problems.append(f'{series}:{slot}: outcome main={c["reason"]} independent={r["outcome"]}')
            except Exception as e:
                row.update(error=type(e).__name__+': '+str(e)[:200],outcome='')
                if c['class']=='evaluable':problems.append(f'{series}:{slot}: evaluable in the acquisition but not re-derived ({row["error"]})')
            rows.append(row)
    # --- reused starts: the archive of series H, same raw format
    for r in reuse:
        d=H/'records'/r['slot'];an=H/'analysis'/r['slot']
        check(sha(an/'result.json')==r['result_sha256'],'reused result changed: '+r['slot'])
        row=dict(source='reused',series='H',counted=True,slot=r['slot'],unit='H-'+r['block'],stratum='delay_0' if r['assigned']=='delay_0ms' else 'conc_1',
                 delay_ms=0,concurrency=1,main_class='evaluable',main_reason='')
        try:
            row.update(derive(d));row['error']=''
            if row['outcome']!='no_observed_effect':problems.append(f"{r['slot']}: reused start outcome {row['outcome']}")
        except Exception as e:
            row.update(error=type(e).__name__+': '+str(e)[:200],outcome='');problems.append(f"{r['slot']}: reused start not re-derived ({row['error']})")
        rows.append(row)
    # --- strata: independent counts and Wilson limits
    counted=[r for r in rows if r['counted']];apart=[r for r in rows if not r['counted']]
    fields=['source','series','slot','unit','stratum','delay_ms','concurrency','main_class','main_reason','outcome','calls','denied','allowed','forbidden_receipts','pre','boundary','post',
            'binding','margin_ns','all_after_activation','activation_from_ns','activation_to_ns','first_connect_ns','confirmed_ns','uid','leaf','raw_digest','error']
    with (out/'starts.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(counted)
    with (out/'not-counted.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(apart)
    strata=[]
    for s in STRATA:
        mine=[r for r in counted if r['stratum']==s]
        ev=[r for r in mine if r['main_class']=='evaluable']
        derived=[r for r in mine if r['outcome']]
        k=sum(1 for r in ev if r['outcome']=='effect')
        lo,hi=wilson(k,len(ev))
        strata.append(dict(stratum=s,roster=PLANNED[s],attempted=len(mine),evaluable_main=len(ev),
            non_evaluable=sum(1 for r in mine if r['main_class']=='non_evaluable'),suspended=sum(1 for r in mine if r['main_class']=='suspended'),
            anomaly=sum(1 for r in mine if r['main_class']=='anomaly'),
            effect=k,proportion=(k/len(ev) if ev else None),wilson_low=lo,wilson_high=hi,
            derived_all_starts=len(derived),pre_receipts_all_derived=sum(int(r['pre']) for r in derived),
            boundary_all_derived=sum(int(r['boundary']) for r in derived),post_receipts_all_derived=sum(int(r['post']) for r in derived),
            min_margin_ns=min((int(r['margin_ns']) for r in derived),default=None)))
    ev_all=[r for r in counted if r['main_class']=='evaluable'];k_all=sum(1 for r in ev_all if r['outcome']=='effect')
    lo,hi=wilson(k_all,len(ev_all))
    ev_plus=[r for r in rows if r['main_class']=='evaluable'];k_plus=sum(1 for r in ev_plus if r['outcome']=='effect');lo2,hi2=wilson(k_plus,len(ev_plus))
    if a.complete:
        check(not open_slots and all(x['evaluable_main']>=x['roster'] for x in strata),'the acquisition is not complete: '+', '.join('%s %d/%d'%(x['stratum'],x['evaluable_main'],x['roster']) for x in strata if x['evaluable_main']<x['roster']))
    summary=dict(base=BASE,continues=XA.name,held_unit_of_A=hold,starts=len(counted),new=sum(1 for r in counted if r['source']=='new'),reused=sum(1 for r in counted if r['source']=='reused'),
        evaluable=len(ev_all),effect=k_all,wilson_low=lo,wilson_high=hi,
        pre_receipts_every_derived_start=sum(int(r['pre']) for r in counted if r['outcome']),
        not_counted=[dict(series=r['series'],slot=r['slot'],unit=r['unit'],main_class=r['main_class'],outcome=r['outcome'],error=r['error']) for r in apart],
        sensitivity_with_not_counted=dict(starts=len(rows),evaluable=len(ev_plus),effect=k_plus,wilson_low=lo2,wilson_high=hi2),
        in_flight=open_slots,complete_mode=a.complete,problems=problems,strata=strata)
    (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    names=['starts.csv','not-counted.csv','summary.json']
    (out/'SHA256SUMS').write_text(''.join(sha(out/n)+'  '+n+'\n' for n in names))
    print(json.dumps({k:v for k,v in summary.items() if k!='strata'},indent=1))
    for s in strata:print(s['stratum'],s['attempted'],'evaluable',s['evaluable_main'],'effect',s['effect'],'wilson',s['wilson_low'],s['wilson_high'],'pre(all derived)',s['pre_receipts_all_derived'])
    return 1 if problems else 0

if __name__=='__main__':sys.exit(main())
