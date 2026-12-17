"""S2 collector predicates. T counts are Pod-wide, including the launcher."""
import datetime,hashlib,ipaddress,json,re
def digest(o):
    return hashlib.sha256(json.dumps(o,separators=(',',':'),sort_keys=True).encode()).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)
def identity(obj,expected):
    need(obj['metadata']['uid']==expected['uid'],'pod_uid')
    need(obj['spec']['nodeName']==expected['node'],'node')
    c,=[x for x in obj['spec']['containers'] if x['name']=='probe']
    need(next(e['value'] for e in c['env'] if e['name']=='RG_S_TRIAL')==expected['trial'],'trial')
    status=obj.get('status',{})
    app=[s for s in status.get('containerStatuses',[]) if s['name']=='probe' and 'running' in s['state']]
    need(len(app)==1,'probe_not_running')
    c=app[0]
    need(c.get('restartCount')==0 and c['imageID']==expected['image'],'app_image_or_restart')
    need(re.fullmatch('containerd://[a-f0-9]{64}',c['containerID']),'container_id')
    cid=c['containerID'].split('//')[1]
    if expected.get('launcher'):
        init,=[x for x in status['initContainerStatuses'] if x['name']=='launcher']
        need(init['state'].get('terminated',{}).get('exitCode')==0 and init['containerID']!=c['containerID'],'launcher_not_finished')
    return cid
def continuity(before,after,expected,cid):
    for k in ('uid','boot','node','trial'):
        need(before[k]==after[k]==expected[k],k)
    for k in ('container','leaf','pid','start_ticks','name'):
        need(before[k]==after[k],k+'_changed')
    need(before['name']=='probe' and before['container']==cid,'container_id')
    need(before['leaf']>0 and before['pid']>1 and before['pid'] in before['tids'] and after['pid'] in after['tids'],'host_pid')
    need(before['mono']<=after['mono'],'clock')
def policy(p,e,leaf):
    s=p['status'];spec=p['spec'];b=spec['binding'];g=e['generation']
    need(g>0 and p['metadata']['generation']==s.get('appliedPolicyGeneration')==g,'generation')
    need(s.get('decision')=='active' and s.get('verificationStatus')=='Verified' and
        any(x['type']=='EnforcementReady' and x['status']=='True' and x.get('observedGeneration')==g for x in s.get('conditions',[])),'readiness')
    need(b['podUID']==e['uid'] and b['nodeIdentity']==s['appliedNodeName']==e['node'],'pod_binding')
    need(spec['enforcementMode']=='enforce' and spec['targetRef']==e['target'],'policy_target')
    need(str(leaf) in s.get('appliedCgroupIDs',[]),'application_leaf_absent')
    need(spec['derivation']['decisionHash']==e['decision'] and spec['derivation']['policyHash']==e['policy']==digest({k:v for k,v in spec.items() if k!='derivation'}),'policy_derivation')
    need(b['imageDigest']==e['image'] and b['decisionID']==e['decision_id'],'decision_identity')
def maps(m,p,leaf,boot):
    need(m['boot']==boot and set(m['hooks'])=={'lsm_exec','lsm_file_open','lsm_connect','lsm_file_perm','lsm_sock_send','lsm_sock_recv'},'kernel_identity')
    s=m['data']
    need(str(leaf) in s['configs'],'missing_map_leaf')
    vals=[int(str(v),0) for v in s['configs'][str(leaf)]['value']]
    need(vals[:5]==[1,1,1,0,0] and not any(vals[5:]),'map_mode_or_override')
    net=p['spec']['networkEgress']
    need(net['defaultAction']=='deny' and set(net['allowedPorts'])=={443,6443,32182},'target_ports')
    allowed={(int.from_bytes(ipaddress.IPv4Interface(ip).ip.packed,'little'),port)
             for ip in net['allowedCIDRs'] for port in net['allowedPorts'] if ip.endswith('/32')}
    need((503393290,32182) in allowed and len(allowed)==9,'target_addresses')
    entries=[r['formatted'] for r in s['net_rules'] if r['formatted']['key']['cgroup_id']==leaf]
    actual={(r['key']['dest_addr_v4'],r['key']['dest_port']) for r in entries if r['value']['allow']==1}
    need(actual==allowed and len(entries)==len(actual),'network_rules')
def proof(o,p,e,valid,minseq,since,until):
    s=o['status']
    need(valid,'external_verifier')
    need(s['evidenceSequence']>minseq,'old_sequence')
    need(o['spec']['nodeName']==e['node'] and o['spec']['targetRef']==e['target'] and s['podUID']==e['uid'],'report_target')
    need(s['authorizationState']=='authorized' and s['policyGeneration']==e['generation'] and s['decisionHash']==e['decision'] and s['policyHash']==e['policy'],'report_binding')
    need(s['decisionID']==e['decision_id'] and s['agentIntegrity']['digestVerified'],'report_integrity')
    # Signed heartbeat resolution is whole seconds. Require its entire bin inside
    # a worker-local interval where the same application is independently observed.
    heartbeat=int(datetime.datetime.fromisoformat(s['lastHeartbeat'].replace('Z','+00:00')).timestamp())*10**9
    need(since<=heartbeat and heartbeat+10**9<=until,'report_not_bracketed')
    # The representative leaf is not an application identity.
    need(str(s['cgroupID']) in p['status']['appliedCgroupIDs'],'unknown_representative')
def recipient(begin_lo,begin_hi,activation,received,errno,verdict):
    if begin_lo is None or activation is None:return 'unknown'
    lo,hi=activation
    need(begin_lo<=begin_hi and lo<=hi,'interval')
    if not (begin_hi<lo or begin_lo>hi):return 'boundary'
    if received is True:return 'pre_effect' if begin_hi<lo else 'post_effect'
    if errno==1 and verdict=='deny' and received is False:return 'kernel_denial'
    return 'unknown'
def unique_pairs(calls,entries):
    """Match only unambiguous per-thread calls. No reuse and no nearest-time fallback."""
    options={}
    for c in calls:
        options[c['id']]={i for i,t in enumerate(entries) if c['tid']==t['tid'] and
            c['start']-1000<=t['ns']<=c['end']+1000 and t.get('port',c['port'])==c['port']}
    pairs={}
    while True:
        singles={k:next(iter(v)) for k,v in options.items() if len(v)==1}
        used=set(singles.values())
        if not singles or len(used)!=len(singles):break
        pairs.update(singles)
        for v in options.values():v.difference_update(used)
    need(len(pairs)==len(calls)==len(entries)==len(options),'missing_or_ambiguous_events')
    return pairs
