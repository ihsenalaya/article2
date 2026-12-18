"""Audit of one B1 slot (one Pod, one load of file opens, three signed reports). Offline, deterministic, public observations only.

  integrity   the slot is complete; the worker, the agent and the Pod did not change; the bench was the frozen one (user space on 2 CPUs, the agent of the unit, a 1 MiB ring buffer); the signed decision
              carries the policy of the series, the applied policy is the expected one and the kernel rule tables equal what it implies, before and after; the load really ran (the generator reports it);
              every signed report is of this Pod and of the active policy generation, the reports follow each other without a gap and the external verifier checked each of them (every check but
              the completeness of the observation passed); for the mixed case the forbidden open was refused;
  accounting  the node counters of the agent (Generated, Emitted, Dropped, read on the worker around the load) satisfy Generated = Emitted + Dropped; their variations are compared with the offered load
              (opens attempted by the generator), with what the signed report counted (processed events) and with the events the agent says it dropped (eventsDroppedSinceLastEvidence);
  windows     for each signed report: conformance, counted events, dropped events, verdict of the external verifier, and the conformance the model expects for that window (b1model.expected);
  trace       attribution slots: the opens of the Pod's cgroup as the kernel recorded them (perf), by thread name, to be compared with what the agent counted.

A divergence between what the agent reports and what the counters or the model say is a FINDING reported in the results; it never makes a slot non evaluable. A slot is non evaluable only when a
precondition or a witness is missing (the sentences of the `require` calls are the ones rclass.py classifies)."""
import json,subprocess as sp
from pathlib import Path
from policy_s import require,get,rows,clean_snapshot,continuity,ID
import b1model,rcfg
import raudit_rg as rg
here=Path(__file__).resolve().parent
KEYS=('generated','emitted','dropped','lsm_hook_entered')

def delta(a,b):
    require(a['boot']==b['boot'],'worker boot changed during the slot')
    return {k:b[k]-a[k] for k in KEYS}
def cpu_window(a,b,uid):
    """Cores used by the agent Pod between two samples of the worker, and the host busy fraction."""
    dt=(b['mono']-a['mono'])/1e9
    require(dt>=1,'witness missing: CPU window too short')
    ja,jb=a['jiffies'],b['jiffies']
    total=sum(jb)-sum(ja);idle=(jb[3]+jb[4])-(ja[3]+ja[4])
    pa,pb=a['pods'].get(uid),b['pods'].get(uid)
    require(pa is not None and pb is not None,'witness missing: agent Pod absent from a CPU sample')
    return dict(window_s=dt,host_busy=1-idle/total,agent_cores=(pb['usage_usec']-pa['usage_usec'])/1e6/dt,agent_user_cores=(pb['user_usec']-pa['user_usec'])/1e6/dt,agent_system_cores=(pb['system_usec']-pa['system_usec'])/1e6/dt,
                agent_mem_mib=pb['mem']/2**20)
def report(d,w,uid,generation):
    """One signed report and the verdict of the external verifier, as archived by the pilot."""
    T=get(d/('T-%s.json'%w));V=get(d/('V-%s.json'%w))
    st=T['status']
    require(st['podUID']==uid and int(st['policyGeneration'])==generation,'witness missing: report of another pod or generation')
    require(V.get('rc') in (0,1) and isinstance(V.get('verdict'),dict),'witness missing: verdict of the external verifier (%s)'%w)
    ver=V['verdict']
    checks={c['name']:c for c in ver['checks']}
    require(all(c['passed'] for n,c in checks.items() if n!='observation-completeness'),'witness missing: the external verifier rejected the %s report: %s'%(w,[n for n,c in checks.items() if not c['passed']]))
    comp=checks['observation-completeness']
    require(ver['valid']==(V['rc']==0) and ver['valid']==comp['passed'],'witness missing: verdict of the external verifier is inconsistent (%s)'%w)
    beh={k:int(v) for k,v in (st.get('behavior') or {}).items()}
    return dict(sequence=int(st['evidenceSequence']),conformance=st['conformance'],behavior=beh,events_dropped=int(st.get('eventsDroppedSinceLastEvidence',0) or 0),drop_count=int(st.get('dropCount',0) or 0),
                verifier=dict(valid=ver['valid'],authorized_and_compliant=ver.get('authorized_and_compliant'),rc=V['rc'],completeness_passed=comp['passed'],completeness=comp['message']),
                heartbeat=st.get('lastHeartbeat'))
def processed(beh):
    return sum(beh.get(k,0) for k in ('execAllowed','execDenied','fileOpenAllowed','fileOpenDenied','connectAllowed','connectDenied','deviceAccessAllowed','deviceAccessDenied'))
def opens(beh):return beh.get('fileOpenAllowed',0)+beh.get('fileOpenDenied',0)
def denied(beh):return sum(beh.get(k,0) for k in b1model.DENIED_KEYS)
def trace_summary(d,uid):
    """Opens of the Pod's cgroup recorded by the kernel (perf), by thread name; checks that the record was running."""
    meta=get(d/'trace-trace-meta.json')['meta']
    require(meta['ready_seen']>=3 and meta['pod_rows']==len([1 for l in (d/'trace-trace.jsonl').read_bytes().splitlines() if l.strip()]),'witness missing: the kernel record of the opens was not running')
    marks={m['name']:m['mono'] for m in meta['marks']}
    require('trigger' in marks and 'end-load' in marks,'witness missing: marks of the kernel record')
    by={};late=0
    for l in (d/'trace-trace.jsonl').read_bytes().splitlines():
        if not l.strip():continue
        r=json.loads(l)
        by[r['comm']]=by.get(r['comm'],0)+1
    return dict(total=meta['pod_rows'],by_thread=dict(sorted(by.items())),node_rows=meta['node_rows'],unparsed_lines=meta['unparsed_lines'],version=meta['version'])

def audit(d,out,private=None):
    out.mkdir(parents=True,exist_ok=True)
    slot=get(d/'slot.json');setup=get(d/'setup.json')
    require(slot['series']==ID and slot['slot'] in (d.name,d.name.split('-r')[0]),'wrong acquisition')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    require(not (d/'failure.json').exists(),'incomplete slot: '+get(d/'failure.json')['error'][:160] if (d/'failure.json').exists() else '')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete slot')
    name=slot['name'];level=slot['condition'];kind=slot['kind'];arm=slot['version'];rate=int(slot['rate']);mode=slot['agent_mode']
    require(slot['app']==b1model.APP and kind in b1model.KIND and arm in b1model.ARMS and mode in b1model.MODES and slot['config'] in b1model.CONFIGS,'incomplete slot: identifiers')
    plan=b1model.slot_plan(kind,level,rate)
    require(setup['name']==name and setup['kind']==kind and setup['condition']==level and int(setup['rate'])==rate and setup['mode']==mode and setup['plan']==plan,'incomplete slot: setup differs from the plan')
    require(setup['model_digest']==b1model.digest(),'rule tables differ from the policy: the frozen model is not the one of the slot')
    # --- the bench and the stability of the worker
    images=json.loads((here/'images.json').read_bytes())
    cfg=get(d/'config.json');pre=get(d/'before.json');post=get(d/'after.json')
    cpus=cfg['cpus']
    require(cpus['nproc']==2 and set(cpus['slices'].values())=={'0-1'},'incomplete slot: the bench is not on 2 CPUs')
    require(cfg['agent']['image']==images[arm+'-agent'] and cfg['agent']['restarts']==0,'incomplete slot: agent of the unit')
    require(cfg['ring']['events']['type']=='ringbuf' and cfg['ring']['events']['max_entries']==1048576 and cfg['ring']['event_counters']['type']=='percpu_array','incomplete slot: ring buffer')
    require(pre['boot']==post['boot'],'worker boot changed during the slot')
    a=get(d/'agent-before.json')
    require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'] and a['image']==images[arm+'-agent'],'agent changed during the slot')
    stable=get(d/'after-stable.json')
    clean_snapshot(pre['maps']);clean_snapshot(post);clean_snapshot(stable)
    pb,pa=get(d/'pod-before.json'),get(d/'pod-after.json')
    require(not pa.get('unavailable') and pb==pa,'pod changed during the slot')
    uid=get(d/'initial.json')['uid']
    ops=rows(d/'ops.jsonl')
    # --- the policy of the Pod: signed decision, applied policy, kernel tables
    pol=b1model.rg_policy(mode)
    P0=get(d/'P-start.json');s0=P0['status']
    require(P0['spec']['binding']['podUID']==uid and P0['spec']['binding']['decisionVersion']==1 and P0['spec']['enforcementMode']==mode
            and s0['appliedPolicyGeneration']==P0['metadata']['generation'] and s0.get('decision')=='active' and s0.get('verificationStatus')=='Verified','generation not active: start')
    generation=int(P0['metadata']['generation'])
    require(rg.policy_matches(P0,pol),'rule tables differ from the policy: applied policy at start')
    ids=s0['appliedCgroupIDs']
    exp=rg.expected_tables(pol,ids)
    m0=get(d/'maps-start.json');continuity(pre['maps'],m0)
    require(rg.observed_tables(m0,ids)==exp,'rule tables differ from the policy: kernel maps at start')
    m1=get(d/'maps-end.json');continuity(m0,m1)
    require(rg.observed_tables(m1,ids)==exp,'rule tables differ from the policy: kernel maps at the end')
    PF=get(d/'P-final.json')
    require(not PF.get('absent') and PF['metadata']['generation']==P0['metadata']['generation'] and PF['status']['appliedPolicyGeneration']==P0['metadata']['generation'],'generation not active: the policy changed during the slot')
    # --- the load
    load=[r for r in ops if r.get('kind')=='load']
    require(len(load)==1 and load[0]['rc']==0,'task failed: the load did not end')
    cmds={r['label']:r for r in ops if r.get('kind')=='cmd'}
    lt=(d/'cmd-load.out').read_bytes().decode('utf8','replace') if plan['device']=='wrapper' else (d/('cmd-%02d.out'%cmds['load']['n'])).read_bytes().decode('utf8','replace')
    g=b1model.parse_rategen(lt)
    require(g is not None and g['failed']==0 and g['processes']==plan['procs'],'task failed: the generator did not report a complete load')
    seconds=g['elapsed_ns']/1e9
    opens_attempted=0 if plan['target'] is None else g['attempted']        # the control without target runs the same loop and the same pacing but opens nothing
    if rate>0:require(g['attempted']>=0.95*rate*b1model.LOAD_S,'task failed: offered load not delivered (%d iterations for %d)'%(g['attempted'],rate*b1model.LOAD_S))
    else:require(g['attempted']>0,'task failed: no opens attempted')
    violation_recorded=0
    if plan['violation']:
        v=[r for r in ops if r.get('kind')=='violation']
        require(len(v)==1,'operation results missing: the violation record')
        vt=(d/('cmd-%02d.out'%cmds['violation']['n'])).read_bytes().decode('utf8','replace')
        vg=b1model.parse_rategen(vt)
        require(vg is not None and vg['attempted']==1 and vg['failed']==1,'witness missing: the forbidden open was not refused')
        violation_recorded=1
    load_info=dict(offered_rate=rate,offered_opens=None if rate==0 else rate*b1model.LOAD_S,attempted=opens_attempted,iterations=g['attempted'],failed=g['failed'],elapsed_s=seconds,achieved_rate=g['attempted']/seconds if seconds else None,first_errno=g['first_errno'],
                   processes=g['processes'],device=plan['device'],trigger=plan['trigger'])
    # --- the node counters of the agent
    cs={n:get(d/('counters-%s.json'%n)) for n in ('idle','start','end','settled')}
    for n,c in cs.items():require(all(c.get(k) is not None for k in KEYS),'witness missing: counters %s'%n)
    nd=delta(cs['start'],cs['settled']);ne=delta(cs['start'],cs['end'])
    counters=dict(load=nd,at_end_of_load=ne,identity_holds=nd['generated']==nd['emitted']+nd['dropped'],identity_holds_at_end=ne['generated']==ne['emitted']+ne['dropped'],
                  loss_fraction=nd['dropped']/nd['generated'] if nd['generated'] else None,absolute=dict(idle={k:cs['idle'][k] for k in KEYS},settled={k:cs['settled'][k] for k in KEYS}))
    # --- the signed reports
    windows={};prev=None
    for w in plan['windows']:
        r=report(d,w,uid,generation)
        if prev is not None:require(r['sequence']==prev['sequence']+1,'witness missing: a signed report is missing between the windows')
        windows[w]=r;prev=r
    first=windows[plan['windows'][0]]
    before=windows.get('before')
    for w,r in windows.items():
        base=windows[plan['windows'][plan['windows'].index(w)-1]] if plan['windows'].index(w)>0 else None
        prior=base['behavior'] if base else {}
        r['behavior_delta']={k:v-prior.get(k,0) for k,v in r['behavior'].items()}
        r['drop_count_delta']=r['drop_count']-base['drop_count'] if base else None
        r['loss']=r['events_dropped']>0
        r['violation']=denied(r['behavior'])>0
        r['expected']=b1model.expected(r['loss'],r['violation'],arm)
        r['as_expected']=r['conformance']==r['expected']
        r['verifier_as_expected']=(r['verifier']['valid']==b1model.VALID[r['conformance']] and r['verifier']['authorized_and_compliant']==b1model.AUTHORIZED_AND_COMPLIANT[r['conformance']])
    during=windows['during']
    # --- accounting between the node counters and the report of the window that holds the load
    acc=dict(report_processed=processed(during['behavior_delta']),node_emitted=nd['emitted'],node_generated=nd['generated'],node_dropped=nd['dropped'],report_events_dropped=during['events_dropped'],
             report_drop_count_delta=during['drop_count_delta'],attempted=opens_attempted)
    if kind!='attribution':
        acc['report_equals_emitted']=acc['report_processed']==nd['emitted']
        acc['dropped_equals_report']=during['events_dropped']==nd['dropped']
        acc['drop_count_equals_report']=during['drop_count_delta']==during['events_dropped']
        acc['off_target_events']=nd['generated']-opens_attempted-violation_recorded-(1+violation_recorded)    # events of the load that are neither opens of the generator, nor the forbidden open, nor the execs of the generators
    else:
        acc['counted_opens']=opens(during['behavior'])
        acc['counted_off_target']=opens(during['behavior'])-opens_attempted
    # --- cost of the agent
    ag=a['uid']
    res=cpu_window(get(d/'cpu-load-start.json'),get(d/'cpu-load-end.json'),ag)
    result=dict(slot=slot['slot'],name=name,config=slot['config'],kind=kind,level=level,arm=arm,mode=mode,offered_rate=rate,boot=pre['boot'],outcome='complete',load=load_info,counters=counters,windows=windows,accounting=acc,agent=res,
                bench=dict(cpus=cpus,ring=cfg['ring'],agent_image=cfg['agent']['image'],programs=cfg['programs']))
    if kind=='attribution':
        t=trace_summary(d,uid)
        gen=t['by_thread'].get('rategen',0)
        t['generator_opens']=gen;t['other_opens']=t['total']-gen
        result['trace']=t
        acc['trace_off_target']=t['other_opens'];acc['trace_generator_equals_attempted']=gen==opens_attempted
    findings=[]
    if not counters['identity_holds']:findings.append('Generated != Emitted + Dropped over the load')
    for w,r in windows.items():
        if not r['as_expected']:findings.append('window %s: conformance %s, expected %s'%(w,r['conformance'],r['expected']))
        if not r['verifier_as_expected']:findings.append('window %s: the external verifier says valid=%s authorized_and_compliant=%s for conformance %s'%(w,r['verifier']['valid'],r['verifier']['authorized_and_compliant'],r['conformance']))
    if kind!='attribution':
        for k in ('report_equals_emitted','dropped_equals_report','drop_count_equals_report'):
            if not acc[k]:findings.append('accounting: '+k+' is false')
    result['findings']=findings
    (out/'result.json').write_text(json.dumps(result,indent=1,sort_keys=True)+'\n')
    return result
