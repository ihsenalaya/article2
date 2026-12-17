"""Audit of one E3 slot (one Pod, a native control and three levels of alternation between two signed decisions). Offline, deterministic, public observations only
(plus the vault for the issuer check).

What is an integrity condition (a failure makes the slot non evaluable) and what is a result:

  integrity   the slot is complete; the agent and the Pod did not change; the signed decision 1 (policy A) was active before the first level and the kernel rule tables
              hold exactly what policy A implies; the native control (no policy) gave only AAA; every level has its updates, its client records and its end-of-level kernel
              tables, and those tables equal what the policy of the LAST APPLIED generation implies; the receipts logged by the server outside the Pod equal the connections that
              the client saw succeed; the signed decisions are the ones the issuer minted.
  results     how many updates were accepted, seen by the operator, applied by the agent; the delays; how many switches the client saw; hybrid decisions and other letters;
              whether the last submitted decision was the one in force at the end; the verdicts of the independent verifier on the signed reports (informational).

The criterion is `e3model.expected`: policy A allows the three witness operations (`AAA`), policy B refuses them (`DDD`). Which letter was in force is read from the signed decision
version (odd = A, even = B), never from a kernel map. The kernel maps are used only to prove that the tables loaded are the ones of the policy that the status reports as applied."""
import csv,json,statistics,subprocess as sp
from pathlib import Path
from policy_s import require,get,rows,sha,clean_snapshot,continuity,ID
import rcfg,e3model
here=Path(__file__).resolve().parent

def fnv(path):
    """FNV-1a 64 over the bytes of the path, as the kernel program hashes it (independent implementation)."""
    h=0xcbf29ce484222325
    for b in path.encode()[:255]:
        h^=b;h=(h*0x100000001b3)&0xFFFFFFFFFFFFFFFF
    return h
def raw_ip(ip):
    a,b,c,d=(int(x) for x in ip.split('.'))
    return a|b<<8|c<<16|d<<24

def expected_tables(pol,ids):
    """Rule entries and cgroup configuration that policy `pol` implies for each cgroup id, from the documented loader semantics."""
    rules=dict(exec={},file={},net={});configs={}
    for cid in ids:
        c=int(cid)
        for key,side in (('exec',pol['exec']),('file',pol['file'])):
            for p in side['allowed']:rules[key][(c,fnv(p))]=1
            for p in side['denied']:rules[key][(c,fnv(p))]=0         # denied entries are written last and replace allowed entries of the same key
        n=pol['net']
        for h in n['allowed_cidrs']:
            if n['allowed_ports']:
                for port in n['allowed_ports']:rules['net'][(c,raw_ip(h),port)]=1
            else:rules['net'][(c,raw_ip(h),0)]=1
        for h in n['denied_cidrs']:rules['net'][(c,raw_ip(h),0)]=0
        configs[c]=(1,int(pol['exec']['default']=='allow'),int(pol['file']['default']=='allow'),int(pol['net']['default']=='allow'),0)
    return rules,configs

def observed_tables(snapshot,ids):
    d=snapshot['data']
    rules=dict(exec={},file={},net={})
    for row in d['exec_rules']:
        f=row['formatted'];rules['exec'][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['file_rules']:
        f=row['formatted'];rules['file'][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['net_rules']:
        f=row['formatted'];rules['net'][(f['key']['cgroup_id'],f['key']['dest_addr_v4'],f['key']['dest_port'])]=f['value']['allow']
    configs={}
    for cid,row in d['configs'].items():
        v=row['formatted']['value']
        configs[int(cid)]=(v['enforcement_mode'],v['exec_default_allow'],v['file_default_allow'],v['net_default_allow'],v['device_default_allow'])
    return rules,configs

def normal_cidrs(values):return sorted(v[:-3] if v.endswith('/32') else v for v in values or [])

def policy_matches(P,pol):
    s=P['spec']
    return (s['exec'].get('defaultAction')==pol['exec']['default'] and sorted(s['exec'].get('allowedPaths') or [])==pol['exec']['allowed'] and sorted(s['exec'].get('deniedPaths') or [])==pol['exec']['denied']
        and s['fileAccess'].get('defaultAction')==pol['file']['default'] and sorted(s['fileAccess'].get('allowedPathPrefixes') or [])==pol['file']['allowed'] and sorted(s['fileAccess'].get('deniedPathPrefixes') or [])==pol['file']['denied']
        and s['networkEgress'].get('defaultAction')==pol['net']['default'] and normal_cidrs(s['networkEgress'].get('allowedCIDRs'))==pol['net']['allowed_cidrs']
        and normal_cidrs(s['networkEgress'].get('deniedCIDRs'))==pol['net']['denied_cidrs'] and sorted(s['networkEgress'].get('allowedPorts') or [])==pol['net']['allowed_ports'])

def stats(values):
    v=sorted(values)
    if not v:return dict(n=0)
    q=lambda p:v[min(len(v)-1,int(p*len(v)))]
    return dict(n=len(v),min=round(v[0],1),median=round(statistics.median(v),1),p90=round(q(0.90),1),p99=round(q(0.99),1),max=round(v[-1],1))

def letter_of(pat):
    """Effective letter of a triple: A and B are the two policies; anything else is a hybrid or an operation caught by a switch."""
    return {'AAA':'A','DDD':'B'}.get(pat,'H')

def merged_runs(records):
    """Client run records of a level merged by effective letter: [(letter, first pattern, triples, real0, real1, id0, id1)]. Hybrids keep their own pattern."""
    out=[]
    for r in records:
        l=letter_of(r['pat'])
        if out and out[-1]['l']==l and (l!='H' or out[-1]['pat']==r['pat']):
            o=out[-1];o['n']+=r['n'];o['real1']=r['real1'];o['id1']=r['id1']
        else:out.append(dict(l=l,pat=r['pat'],n=r['n'],real0=r['real0'],real1=r['real1'],id0=r['id0'],id1=r['id1']))
    return out

def clock_offset(recv,runs):
    """Offset of the worker clock relative to the pilot clock, in ms: pilot_time = worker_time + offset. The connection of the first triple of a run was received by the pilot
    at time T inside [real0,real0e] of the client, that of the last triple inside [real1s,real1]. Every such receipt bounds the offset; the intersection of all bounds is returned."""
    lo,hi=-10**18,10**18
    n=0
    for r in runs:
        for i,a,b in ((r['id0'],r['real0'],r['real0e']),(r['id1'],r['real1s'],r['real1'])):
            if i in recv:
                lo=max(lo,recv[i]-b);hi=min(hi,recv[i]-a);n+=1
    return dict(samples=n,low_ms=round(lo/1e6,2),high_ms=round(hi/1e6,2),consistent=lo<=hi) if n else dict(samples=0,consistent=False)

def disagreement(stable,accepted,initial,mid):
    """Share of the time spent in stable runs during which the letter in force differs from the letter of the latest accepted submission (pilot clock, ns)."""
    marks=[(u['submit_utc'],u['letter']) for u in accepted]
    total=bad=0
    for r in stable:
        a=r['real0']+mid;b=r['real1']+mid
        cuts=[a]+[t for t,_ in marks if a<t<b]+[b]
        for x,y in zip(cuts,cuts[1:]):
            held=initial
            for t,l in marks:
                if t<=x:held=l
            total+=y-x
            if held!=r['l']:bad+=y-x
    return round(bad/total,4) if total else None

def audit(d,out,private=None):
    out.mkdir(parents=True,exist_ok=True)
    slot=get(d/'slot.json');setup=get(d/'setup.json')
    require(slot['series']==ID and slot['slot'] in (d.name,d.name.split('-r')[0]),'wrong acquisition')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    require(not (d/'failure.json').exists(),'incomplete slot: '+get(d/'failure.json')['error'][:160] if (d/'failure.json').exists() else '')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete slot')
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed during the slot')
    pb,pa=get(d/'pod-before.json'),get(d/'pod-after.json')
    require(not pa.get('unavailable') and pb==pa,'pod changed during the slot')
    pre=get(d/'before.json');post=get(d/'after.json');stable=get(d/'after-stable.json')
    clean_snapshot(pre);clean_snapshot(post);clean_snapshot(stable)
    pod=int(setup['pod']);name=slot['name']
    planned=[(float(x['rate']),float(x['seconds'])) for x in setup['levels']]
    formal=pod<11
    require(planned==[tuple(map(float,x)) for x in (e3model.LEVELS if formal else e3model.PILOT_LEVELS)],'incomplete slot: levels')
    uid=get(d/'initial.json')['uid']
    # ---- records of the client
    ops=rows(d/'ops.jsonl')
    require(sum(1 for r in ops if r.get('kind')=='end')==1 and not [r for r in ops if r.get('kind')=='garbled'] and any(r.get('kind')=='ready' and r.get('ready')==1 for r in ops),'operation results missing: client')
    by_prefix={};current=None;done=set()
    for r in ops:
        k=r.get('kind')
        if k=='level_start':current=r['prefix'];by_prefix[current]=[]
        elif k=='run':
            require(current is not None,'operation results missing: run outside a level');by_prefix[current].append(r)
        elif k=='level_done':
            require(r['prefix']==current,'operation results missing: level order');done.add(current);current=None
    prefixes=[name+'-c']+['%s-%d'%(name,i) for i in range(1,len(planned)+1)]
    require(list(by_prefix)==prefixes and done==set(prefixes),'operation results missing: levels')
    # the ids of one prefix are the ids of its level_done record; runs must tile them
    finish={r['prefix']:r for r in ops if r.get('kind')=='level_done'}
    for p in prefixes:
        rs=by_prefix[p]
        require(rs and rs[0]['id0']==finish[p]['first'] and rs[-1]['id1']==finish[p]['last'] and all(rs[i]['id1']+1==rs[i+1]['id0'] for i in range(len(rs)-1)),'operation results missing: runs of '+p)
        require(all(r['n']==r['id1']-r['id0']+1 and len(r['pat'])==3 for r in rs),'operation results missing: run size in '+p)
    # ---- receipts of the server outside the Pod
    recv=get(d/'receiver.json')
    received={p:{i for a,b in recv['ranges'].get(p,[]) for i in range(a,b+1)} for p in prefixes}
    require(not recv['ranges'].get('unmatched'),'witness missing: unmatched connection')
    for p in prefixes:
        seen=set();refused=set()
        for r in by_prefix[p]:
            ids=range(r['id0'],r['id1']+1)
            if r['pat'][2]=='A':seen.update(ids)
            elif r['pat'][2]=='D':refused.update(ids)
        require(seen<=received[p] and not (refused&received[p]),'witness missing: receipts of %s differ from the client (%d seen not received, %d refused but received)'%(p,len(seen-received[p]),len(refused&received[p])))
    # ---- native control: no policy, the witness triples must all succeed
    ctl=by_prefix[name+'-c']
    controls=[dict(pod=pod,level='control',triples=sum(r['n'] for r in ctl),patterns=sorted({r['pat'] for r in ctl}))]
    require(all(r['pat']=='AAA' for r in ctl),'witness missing: native control is not AAA ('+','.join(sorted({r['pat'] for r in ctl}))+')')
    # ---- signed decision 1 active before the first level
    P0=get(d/'P-start.json');s0=P0['status']
    require(P0['spec']['binding']['podUID']==uid and P0['spec']['binding']['decisionVersion']==1 and P0['spec']['enforcementMode']=='enforce'
            and s0['appliedPolicyGeneration']==P0['metadata']['generation'] and s0.get('decision')=='active','generation not active: start')
    require(policy_matches(P0,e3model.policy('A')),'rule tables differ from the policy: applied policy at start')
    ids=s0['appliedCgroupIDs']
    exp_rules,exp_configs=expected_tables(e3model.policy('A'),ids)
    m0=get(d/'maps-start.json');continuity(pre,m0)
    obs_rules,obs_configs=observed_tables(m0,ids)
    require(obs_rules==exp_rules and obs_configs==exp_configs,'rule tables differ from the policy: kernel maps at start')
    # ---- policy watch: generation <-> decision version, first time seen and first time applied (pilot monotonic clock)
    watch=rows(d/'policy-watch.jsonl')
    gen_version={};first_seen={};first_applied={};latest_by_applied={}
    for w in watch:
        g=w['gen']
        if w['ver'] is not None:
            gen_version.setdefault(g,w['ver']);first_seen.setdefault(g,w['mono'])
        if w['applied'] is not None and w['applied']>=1:
            first_applied.setdefault(w['applied'],w['mono'])
    version_gen={}
    for g,v in gen_version.items():version_gen.setdefault(v,g)
    levels=rows(d/'levels.jsonl');updates=rows(d/'updates.jsonl')
    off=clock_offset({int(i):t for i,t in recv['times'].items()},[r for p in prefixes for r in by_prefix[p]])
    require(off['consistent'] and off['samples']>=4,'witness missing: clock offset between the machines is inconsistent')
    mid=(off['low_ms']+off['high_ms'])/2.0*1e6
    prev_maps=m0
    result_levels=[];detail=[]
    version=1                                           # last submitted version before the level
    state_letter='A'                                    # letter in force at the start of the level
    for n,(rate,seconds) in enumerate(planned,1):
        lv=[r for r in levels if r.get('level')==n]
        begin=next((r for r in lv if 'start_mono' in r),None);endr=next((r for r in lv if 'end_mono' in r),None);mp=next((r for r in lv if 'maps_mono' in r),None)
        require(begin and endr and mp,'operation results missing: level %d records'%n)
        ups=sorted([u for u in updates if u['level']==n],key=lambda u:u['i'])
        require([u['i'] for u in ups]==list(range(len(e3model.schedule(rate,seconds)))) and [u['version'] for u in ups]==list(range(version+1,version+1+len(ups))),'operation results missing: updates of level %d'%n)
        version=ups[-1]['version']
        accepted=[u for u in ups if u['http']==200]
        # kernel tables at the end of the level equal the tables of the last APPLIED generation
        applied_gen=mp['applied']
        require(applied_gen is not None and applied_gen in gen_version,'generation not active: level %d'%n)
        applied_version=gen_version[applied_gen]
        pol=e3model.policy(e3model.letter(applied_version))
        m=get(d/('maps-L%d.json'%n));continuity(prev_maps,m);prev_maps=m
        exp_rules,exp_configs=expected_tables(pol,ids)
        obs_rules,obs_configs=observed_tables(m,ids)
        require(obs_rules==exp_rules and obs_configs==exp_configs,'rule tables differ from the policy: kernel maps at the end of level %d (applied version %d)'%(n,applied_version))
        # delays on the pilot clock (monotonic, same machine as the submission)
        t_seen=[];t_applied=[];seen_v=set();applied_v=set()
        for u in accepted:
            g=version_gen.get(u['version'])
            if g is not None:
                seen_v.add(u['version']);t_seen.append((first_seen[g]-u['submit_mono'])/1e6)
                if g in first_applied:applied_v.add(u['version']);t_applied.append((first_applied[g]-u['submit_mono'])/1e6)
        # client side: the runs of the level, in the pilot clock through the measured offset
        runs=[r for r in by_prefix['%s-%d'%(name,n)]]
        merged=merged_runs(runs)
        stable=[r for r in merged if r['l'] in 'AB']
        hybrids=[r for r in merged if r['l']=='H']
        # a switch is a change of stable letter; its time is the first triple of the new letter
        switches=[];last=state_letter
        for r in merged:
            if r['l'] in 'AB':
                if last is not None and last!=r['l']:switches.append(dict(letter=r['l'],t_pilot_ns=r['real0']+mid,id=r['id0']))
                last=r['l']
        disagree=disagreement(stable,accepted,e3model.letter(ups[0]['version']-1),mid)
        # the k-th switch seen by the client is matched with the k-th change of letter among the applied versions (in the order of their application)
        applied_order=sorted((first_applied[version_gen[u['version']]],u) for u in accepted if u['version'] in applied_v)
        changes=[];held=state_letter
        for _,u in applied_order:
            if u['letter']!=held:changes.append(u);held=u['letter']
        paired=min(len(changes),len(switches))
        flips=[(switches[k]['t_pilot_ns']-changes[k]['submit_utc'])/1e6 for k in range(paired)]
        matches=len(changes)==len(switches) and all(switches[k]['letter']==changes[k]['letter'] for k in range(paired))
        state_letter=held
        stray=sorted({r['pat'] for r in runs if 'x' in r['pat']})
        res=dict(level=n,rate_hz=rate,seconds=seconds,submitted=len(ups),accepted=len(accepted),rejected=len(ups)-len(accepted),
                 submit_lateness_ms=stats([u['late_ms'] for u in ups]),
                 policy_versions_seen=len(seen_v),policy_versions_applied=len(applied_v),versions_not_applied=len(accepted)-len(applied_v),
                 applied_fraction=round(len(applied_v)/len(accepted),4) if accepted else None,
                 submit_to_policy_ms=stats(t_seen),submit_to_applied_status_ms=stats(t_applied),submit_to_first_effect_ms=stats(flips),
                 time_share_in_force_differs_from_latest_submission=disagree,applied_letter_changes=len(changes),switches_match_applied=matches,
                 triples=sum(r['n'] for r in runs),switches_seen=len(switches),hybrid_runs=len(hybrids),hybrid_triples=sum(r['n'] for r in hybrids),
                 hybrid_patterns=sorted({r['pat'] for r in hybrids}),other_letter_patterns=stray,
                 last_submitted_version=ups[-1]['version'],applied_version_at_end=applied_version,last_submitted_in_force=applied_version==ups[-1]['version'],
                 maps_equal_applied_policy=True)
        result_levels.append(res)
        for r in merged:
            detail.append(dict(level=n,kind='run',letter=r['l'],pattern=r['pat'],triples=r['n'],start_ms_pilot=round((r['real0']+mid-begin['start_utc'])/1e6,1),end_ms_pilot=round((r['real1']+mid-begin['start_utc'])/1e6,1)))
        for u in ups:
            g=version_gen.get(u['version'])
            detail.append(dict(level=n,kind='update',version=u['version'],letter=u['letter'],http=u['http'],start_ms_pilot=round((u['submit_utc']-begin['start_utc'])/1e6,1),
                               to_policy_ms=round((first_seen[g]-u['submit_mono'])/1e6,1) if g in first_seen else '',to_applied_ms=round((first_applied[g]-u['submit_mono'])/1e6,1) if g in first_applied else '',generation=g if g is not None else ''))
    continuity(prev_maps,post)
    # ---- verifier: informational, per signed report
    verdicts=[r for r in (rows(d/'verdicts.jsonl') if (d/'verdicts.jsonl').exists() else []) if 'verdict' in r]
    errors=[r for r in (rows(d/'verdicts.jsonl') if (d/'verdicts.jsonl').exists() else []) if 'error' in r]
    by_gen={}
    for r in verdicts:
        g=r['generation'];x=by_gen.setdefault(g,dict(generation=g,letter=e3model.letter(gen_version[g]) if g in gen_version else '?',reports=0,valid=0,failed_checks=set()))
        x['reports']+=1;v=r['verdict']
        if v.get('valid'):x['valid']+=1
        else:x['failed_checks'].update(c['name'] for c in v.get('checks',[]) if not c.get('passed'))
    verifier=dict(reports=len(verdicts),valid=sum(x['valid'] for x in by_gen.values()),generations_verified=len(by_gen),appraisal_errors=len(errors),
                  failing_checks=sorted({c for x in by_gen.values() for c in x['failed_checks']}))
    if private:
        from verify_issuer import inspect
        require(inspect(d,private)['verified'],'issuer')
    with (out/'levels.csv').open('w',newline='') as f:
        flat=[dict(slot=d.name,pod=pod,**{k:(json.dumps(v,sort_keys=True) if isinstance(v,(dict,list)) else v) for k,v in r.items()}) for r in result_levels]
        w=csv.DictWriter(f,fieldnames=list(flat[0]),lineterminator='\n');w.writeheader();w.writerows(flat)
    with (out/'timeline.csv').open('w',newline='') as f:
        fields=['slot','level','kind','version','letter','http','pattern','triples','start_ms_pilot','end_ms_pilot','to_policy_ms','to_applied_ms','generation']
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n',restval='');w.writeheader()
        for r in detail:w.writerow(dict(slot=d.name,**r))
    result=dict(slot=d.name,series=slot['series'],version=slot['version'],condition=slot['condition'],trial=slot['trial'],uid=uid,node=pb['node'],boot=pre['boot'],pod=pod,
                outcome='complete',levels=result_levels,control=controls,clock_offset=off,verifier=verifier,raw_digest=sha(d/'SHA256SUMS'))
    (out/'result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result
