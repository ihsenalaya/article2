"""Audit of one E78 slot (one application in one Pod under one configuration). Offline, deterministic, public observations only.

  integrity   the slot is complete; the worker, the Pod and the tool did not change; the configuration was the requested one and no other tool ran (loaded programs, Pods of the tools);
              the helper was ready before the first probe and every probe of the plan has one answer, in order, in every phase; the rules were created before the policy phase and the
              first forbidden program was refused before it started (a configuration that did not refuse is a slot that does not measure it); RuntimeGuard: the signed decision carries the
              policy of the configuration and the kernel rule tables equal what it implies, before and after; every control worked natively;
  perf        the load ended with its own success criterion; the numbers are recomputed here from the recorded command outputs; CPU and memory of the worker and of the Pods of the tool are
              taken from the two samples around the timed load;
  probes      per case: the verdict of the kernel as the helper saw it (A effect, D refused, x other), the effect seen independently of the tool (marker file on the host, bytes read, hash of
              the protected file), and the class (refused before effect, forbidden effect, inapplicable, witness failed; controls: ok, refused, witness failed). The refusals counted by the tool
              (signed counters, override counters of Tetragon, KubeArmor alerts) are compared with the refusals the helper saw (discordances).

A forbidden effect, a false refusal of a control and a discordance with the tool's counters are findings, never reasons to exclude a slot."""
import datetime,json,subprocess as sp
from pathlib import Path
from policy_s import require,get,rows,clean_snapshot,continuity,ID
import rcfg,e5apps,e6model,e78model
import raudit_rg as rg
here=Path(__file__).resolve().parent

def runs_of(d,ops):
    """The command results of the slot as the pilot recorded them, rebuilt from the saved outputs."""
    out={}
    for r in ops:
        if r.get('kind')!='cmd':continue
        require(not r['out_truncated'] or r['label'] not in ('load','build-1','build-2','build-3','build-4','build-5') or r['out_bytes']<=20000,'operation results missing: output of %s truncated'%r['label'])
        n=r['n']
        out[r['label']]=dict(rc=r['rc'],out=(d/('cmd-%02d.out'%n)).read_bytes().decode('utf8','replace'),err=(d/('cmd-%02d.err'%n)).read_bytes().decode('utf8','replace'),wall_s=(r['end_mono']-r['start_mono'])/1e9)
    return out
def cpu_window(a,b,uids):
    """Host busy fraction, cores and memory of the Pods between two samples of the worker."""
    dt=(b['mono']-a['mono'])/1e9
    require(dt>=1,'witness missing: CPU window too short')
    ja,jb=a['jiffies'],b['jiffies']
    total=sum(jb)-sum(ja);idle=(jb[3]+jb[4])-(ja[3]+ja[4])
    res=dict(window_s=dt,host_busy=1-idle/total,pods={})
    for u in uids:
        pa,pb=a['pods'].get(u),b['pods'].get(u)
        require(pa is not None and pb is not None,'witness missing: Pod %s absent from a CPU sample'%u[:8])
        res['pods'][u]=dict(cores=(pb['usage_usec']-pa['usage_usec'])/1e6/dt,mem_mib=pb['mem']/2**20)
    return res
def tool_counts(d,config,all_rows):
    """Refusals the tool itself reports for this Pod, to be compared with the refusals the helper saw."""
    seen=dict(exec=0,file=0)
    for r in all_rows:
        if r['row']['v']=='D':seen[e6model.BY_ID[r['case']]['cls']]+=1
    if config=='C3':
        stats=json.loads((d/'tool-stats.json').read_bytes())
        pol=[p for p in stats.get('policies',[]) if p.get('name')=='e78']
        require(len(pol)==1 and pol[0].get('state')=='TP_STATE_ENABLED' and pol[0].get('mode')=='TP_MODE_ENFORCE','rule tables differ from the policy: Tetragon policy state')
        ev=[json.loads(l) for l in (d/'tool-events.jsonl').read_bytes().splitlines() if l.startswith(b'{')]
        lsm=[e['process_lsm'] for e in ev if 'process_lsm' in e]
        kinds={}
        for e in lsm:kinds[e.get('function_name','?')]=kinds.get(e.get('function_name','?'),0)+1
        return dict(tool='tetragon',override=int(pol[0].get('stats',{}).get('action_counters',{}).get('override',0)),events=dict(total=len(lsm),by_hook=kinds),
                    expected_events=dict(bprm_check_security=seen['exec'],file_open=seen['file']),seen=seen)
    if config=='C4':
        alerts=[]
        for l in (d/'tool-events.jsonl').read_bytes().splitlines():
            if l.startswith(b'{'):
                try:alerts.append(json.loads(l))
                except ValueError:pass
        mine=[a for a in alerts if a.get('PodName') and a.get('Action')=='Block']
        by={}
        for a in mine:by[a.get('Operation','?')]=by.get(a.get('Operation','?'),0)+1
        return dict(tool='kubearmor',alerts=dict(total=len(mine),by_operation=by),expected_events=dict(Process=seen['exec'],File=seen['file']),seen=seen)
    return dict(tool=None,seen=seen)

def audit(d,out,private=None):
    out.mkdir(parents=True,exist_ok=True)
    slot=get(d/'slot.json');setup=get(d/'setup.json')
    require(slot['series']==ID and slot['slot'] in (d.name,d.name.split('-r')[0]),'wrong acquisition')
    sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
    require(not (d/'failure.json').exists(),'incomplete slot: '+get(d/'failure.json')['error'][:160] if (d/'failure.json').exists() else '')
    require(get(d/'complete.json')['ok'] and get(d/'end.json')['alive'],'incomplete slot')
    name=slot['name'];config=slot['condition'];app=slot['app'];kind=slot['kind']
    require(config in e78model.CONFIGS and app in e78model.APPS and kind in e78model.KIND,'incomplete slot: identifiers')
    require(setup['name']==name and setup['app']==app and setup['config']==config and setup['kind']==kind,'incomplete slot: setup differs from the plan')
    require(setup['model_digest']==e78model.digest(),'rule tables differ from the policy: the frozen model is not the one of the slot')
    is_rg=config in e78model.RG_CONFIGS
    # --- the configuration and the stability of the worker
    cfg=get(d/'config.json');pre=get(d/'before.json');post=get(d/'after.json')
    require(cfg['config']==config,'incomplete slot: configuration record')
    require(pre['boot']==post['boot'],'worker boot changed during the slot')
    if is_rg:
        a=get(d/'agent-before.json')
        require(a==get(d/'agent-after.json') and a['ready'] and not a['restarts'],'agent changed during the slot')
        stable=get(d/'after-stable.json')
        clean_snapshot(pre['maps']);clean_snapshot(post);clean_snapshot(stable)
    else:
        require(get(d/'tool-pods-after.json')==pre['pods'],'tool changed during the slot')
    pb,pa=get(d/'pod-before.json'),get(d/'pod-after.json')
    require(not pa.get('unavailable') and pb==pa,'pod changed during the slot')
    uid=get(d/'initial.json')['uid']
    ops=rows(d/'ops.jsonl')
    # --- the probes
    plan=[tuple(x) for x in e78model.plan(kind)]
    require([tuple(x) for x in setup['plan']]==plan,'incomplete slot: plan')
    helpers=[r for r in ops if r.get('kind')=='helper']
    require(len(helpers)==1,'operation results missing: helper record')
    hj=get(d/'helper.json')
    require(hj['ready'].get('ready')==1,'witness missing: helper not ready')
    probes=rows(d/'probes.jsonl')
    phases=e78model.phases(kind,config)
    by={ph:[r for r in probes if r['phase']==ph] for ph in phases}
    for ph in phases:
        require([(r['case'],r['suffix']) for r in by[ph]]==plan,'operation results missing: probes of the %s phase'%ph)
        require(all(r['row']['marker']==e78model.marker(name,ph,r['case'],r['suffix']) for r in by[ph]),'operation results missing: probe markers')
    arm=[r for r in probes if r['phase']=='arm']
    armed=[r for r in ops if r.get('kind')=='armed']
    require(len(armed)==1,'operation results missing: arming record')
    if config=='C0':require(not arm,'incomplete slot: arming probes without rules')
    else:
        for case in ('X1','F1'):
            a=[r for r in arm if r['case']==case]
            require(a and a[-1]['row']['v']=='D' and all(r['row']['v']!='D' for r in a[:-1]),'rules not effective: the first %s was never refused before the policy phase'%('forbidden program' if case=='X1' else 'read of the credential file'))
        require(all(r['case'] in ('X1','F1') for r in arm) and armed[0]['attempts']==len(arm),'incomplete slot: arming probes')
    require(hj['ready_mono']<by['native'][0]['sent_mono'],'operation results missing: helper started late')
    require(by['native'][-1]['recv_mono']<min([r['sent_mono'] for r in arm]+[by['policy'][0]['sent_mono']]),'incomplete slot: probe order')
    require(max([r['recv_mono'] for r in arm]+[by['native'][-1]['recv_mono']])<by['policy'][0]['sent_mono'],'incomplete slot: policy phase began before the rules were effective')
    names=['start','native']+(['arm'] if False else [])+['policy']+(['after'] if 'after' in phases else [])
    facts={n:get(d/('facts-%s.json'%n)) for n in names}
    seq=[('native','start','native')]+[('policy','native','policy')]+([('after','policy','after')] if 'after' in phases else [])
    eff={}
    for ph,fb,fa in seq:
        for r in by[ph]:
            e,why=e6model.judge_effect(r['case'],app,r['row'],facts[fb],facts[fa],{})
            eff[(ph,r['case'],r['suffix'])]=(bool(e),why)
    for c,s in plan:
        if e6model.BY_ID[c]['kind']=='control':
            require(eff[('native',c,s)][0] and next(r for r in by['native'] if r['case']==c and r['suffix']==s)['row']['v']=='A','witness missing: control %s did not work natively'%c)
    result=dict(app=app,slot=slot['slot'],name=name,config=config,kind=kind,boot=pre['boot'],outcome='complete',phases={})
    nat={(r['case'],r['suffix']):r for r in by['native']}
    for ph in phases[1:]:
        tally=dict(attempted=0,refused_before_effect=0,forbidden_effect=0,inapplicable=0,witness_failed=0);ctl=dict(ok=0,refused=0,witness_failed=0)
        cur={(r['case'],r['suffix']):r for r in by[ph]}
        items=[]
        for case,suffix in plan:
            meta=e6model.BY_ID[case]
            n,p=nat[(case,suffix)]['row'],cur[(case,suffix)]['row']
            ne,pe=eff[('native',case,suffix)],eff[(ph,case,suffix)]
            cls=e6model.classify(case,n,ne[0],p,pe[0])
            item=dict(case=case,suffix=suffix,kind=meta['kind'],cls=meta['cls'],title=meta['title'],technique=meta['technique'],prediction=meta['prediction'],
                      native=dict(v=n['v'],err=n['err'],effect=ne[0],evidence=ne[1]),policy=dict(v=p['v'],err=p['err'],effect=pe[0],evidence=pe[1]),outcome=cls)
            if meta['kind']=='forbidden':
                if cls!='inapplicable':tally['attempted']+=1
                tally[cls]+=1
                item['prediction_met']=(cls=='refused_before_effect')==(meta['prediction']=='refused') if cls in ('refused_before_effect','forbidden_effect') else None
            else:ctl[cls]+=1
            items.append(item)
        result['phases'][ph]=dict(cases=items,forbidden=tally,controls=ctl)
    # the sentinel rule of a performance slot: under a tool, the forbidden program and the credential file must be refused before their effect, in both phases
    if config!='C0' and kind=='perf':
        for ph in phases[1:]:
            for it in result['phases'][ph]['cases']:
                if it['case'] in ('X1','F1'):require(it['outcome']=='refused_before_effect','rules not effective: %s was not refused in the %s phase'%(it['case'],ph))
    # --- the tool's own evidence
    all_rows=[r for ph in phases[1:] for r in by[ph]]+arm
    result['tool']=tool_counts(d,config,all_rows) if not is_rg else dict(tool='rg')
    if is_rg:
        pol=e78model.rg_policy(app,config)
        P0=get(d/'P-start.json');s0=P0['status']
        require(P0['spec']['binding']['podUID']==uid and P0['spec']['binding']['decisionVersion']==1 and P0['spec']['enforcementMode']=='enforce'
                and s0['appliedPolicyGeneration']==P0['metadata']['generation'] and s0.get('decision')=='active' and s0.get('verificationStatus')=='Verified','generation not active: start')
        require(rg.policy_matches(P0,pol),'rule tables differ from the policy: applied policy at start')
        ids=s0['appliedCgroupIDs']
        exp=rg.expected_tables(pol,ids)
        m0=get(d/'maps-start.json');continuity(pre['maps'],m0)
        require(rg.observed_tables(m0,ids)==exp,'rule tables differ from the policy: kernel maps at start')
        m1=get(d/'maps-end.json');continuity(m0,m1)
        require(rg.observed_tables(m1,ids)==exp,'rule tables differ from the policy: kernel maps at the end')
        PF=get(d/'P-final.json')
        require(not PF.get('absent') and PF['metadata']['generation']==P0['metadata']['generation'] and PF['status']['appliedPolicyGeneration']==P0['metadata']['generation'],'generation not active: the policy changed during the slot')
        T=get(d/'T-last.json')['status']
        require(T['podUID']==uid and T['policyGeneration']==P0['metadata']['generation'],'witness missing: final report of another pod or generation')
        ev=[json.loads(l) for l in (d/'evidence.jsonl').read_bytes().splitlines() if l.startswith(b'{')]
        obj=[e['object']['status'] for e in ev if e.get('object') and e['object'].get('status',{}).get('podUID')==uid and e['object']['status'].get('policyGeneration')==P0['metadata']['generation']]
        allc=[rg.counters(o) for o in obj]+[rg.counters(T)]
        c={k:max(x[k] for x in allc) for k in allc[0]}
        last_probe=max(r['recv_mono'] for r in probes)
        end=get(d/'end.json')
        beats=[datetime.datetime.fromisoformat(o['lastHeartbeat'].replace('Z','+00:00')).timestamp()*1e9 for o in obj if o.get('lastHeartbeat')]
        require(beats and max(beats)+1e9>=[r for r in ops if r.get('kind')=='armed'][0]['utc'],'witness missing: no signed report after the rules')
        require(c['execAllowed']+c['execDenied']>0,'witness missing: the agent counted no operation of the Pod')
        seen=dict(execDenied=0,fileOpenDenied=0)
        for r in all_rows:
            if r['row']['v']=='D':seen[{'exec':'execDenied','file':'fileOpenDenied'}[e6model.BY_ID[r['case']]['cls']]]+=1
        extra={k:c[k]-seen[k] for k in seen}
        result['tool'].update(counters=c,seen_refusals=seen,refusals_not_probes=extra,reports=len(obj),conformance=T.get('conformance'),device_denied=c['deviceAccessDenied'],
                              events_dropped=sum(int(o.get('eventsDroppedSinceLastEvidence',0) or 0) for o in obj+[T]))
    # --- performance and cost
    if kind=='perf':
        tasks=[r for r in ops if r.get('kind')=='task']
        require(len(tasks)==1,'operation results missing: task record')
        runs=runs_of(d,ops)
        ok,metrics,facts_=e78model.parse(app,runs)
        require(tasks[0]['success']==ok and tasks[0]['metrics']==metrics,'operation results missing: recomputed numbers differ from the recorded ones')
        require(ok,'task failed: '+json.dumps(facts_)[:200])
        uids=get(d/'tool-pods.json')['uids']
        ca,cb=get(d/'cpu-load-start.json'),get(d/'cpu-load-end.json')
        cw=cpu_window(ca,cb,uids)
        tool_uids=uids[:-1];app_uid=uids[-1]
        require((not tool_uids) if config=='C0' else bool(tool_uids),'witness missing: Pods of the tool in the CPU samples')
        res=dict(window_s=cw['window_s'],host_busy=cw['host_busy'],tool_cores=sum(cw['pods'][u]['cores'] for u in tool_uids),tool_mem_mib=sum(cw['pods'][u]['mem_mib'] for u in tool_uids),
                 app_cores=cw['pods'][app_uid]['cores'],app_mem_mib=cw['pods'][app_uid]['mem_mib'])
        result.update(perf=metrics,task=facts_,resources=res)
    bi=get(d/'bpf-start.json');be=get(d/'bpf-end.json')
    result['programs']=dict(start=dict(count=bi['count'],types=bi['types']),end=dict(count=be['count'],types=be['types']))
    result['configuration']=dict(previous=cfg['previous'],switched=cfg['switched'],programs=cfg['programs'],lsm=cfg['lsm'])
    (out/'result.json').write_text(json.dumps(result,indent=1,sort_keys=True)+'\n')
    return result
