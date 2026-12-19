"""Replay F4 host observations from captured JSON without any cluster calls."""
import hashlib
import json

import f4_worker as fw
from worker import decode, number, require


def subinterval(child, parent):
    require(len(child) == 2 and parent[0] <= child[0] <= child[1] <= parent[1],
            'worker read outside observation interval')


def read_maps(sample, hooks, maps):
    programs = sample['programs']
    require(len(programs) == 4 and len(set(hooks.values())) == 4 and
            {p['name']: p['id'] for p in programs if p['type'] == 'tracepoint'} == hooks and
            set(hooks) == set(fw.HOOKS), 'audit tracepoints')
    linked = {p['prog_id'] for p in sample['links'] + sample.get('perf', [])}
    require(linked == set(hooks.values()), 'audit attachments')
    require(len(sample['maps']) == len(fw.MAPS) and
            {p['name']: p['id'] for p in sample['maps']} == maps and set(maps) == set(fw.MAPS),
            'worker map identities')
    for p in programs:
        family = {'trace_execve': 'exec_rules', 'trace_connect': 'net_rules'}.get(p['name'], 'file_rules')
        require({maps[k] for k in ('event_counters', 'cgroup_configs', family)} <= set(p['map_ids']),
                'worker program-to-map link')


def read_dump(data, mid, cg, interval):
    subinterval(data['read_ns'], interval)
    keys = data['cgroup_keys']
    rows = data['matched']
    require(data['map_id'] == mid and len(keys) == data['count'] and keys.count(cg) == len(rows),
            'map key count')
    if len(rows) == len(keys):
        require(hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                == data['sha256'], 'map digest')
    return rows


def configuration(sample, cg, maps, interval, boundary):
    data = sample['config']
    rows = read_dump(data, maps['cgroup_configs'], cg, interval)
    require(len(rows) <= 1, 'repeated cgroup key')
    if boundary:
        for name in fw.RULES:
            require(not read_dump(sample['rules'][name], maps[name], cg, interval),
                    'unexpected rule in the measured cgroup')
    if not rows:
        return None
    row = rows[0]
    entry = fw.config(row, cg)
    require(entry['enforcement_mode'] == entry['benchmark_mode'] == entry['deny_override'] == 0
            and all(entry[key] == 0 for key in fw.DEFAULTS), 'non-default configuration')
    if 'formatted' in row and 'key' in row and 'value' in row:
        # Some bpftool versions provide both the raw ABI bytes and the BTF representation.
        require(number(row['key']) == cg, 'configuration ABI key')
        if type(row['value']) is list:
            require(len(row['value']) == 8 and not any(number(b) for b in row['value']), 'configuration ABI')
    if boundary:
        entry['policy_matches'] = True
    return entry


def captured_task(tasks, identity):
    rows = [t for t in tasks if t['pid'] == t['tid'] == identity['pid']
            and t['start_ticks'] == identity['start_ticks']]
    require(len(rows) == 1, 'missing or repeated process identity')
    return rows[0]


def verify_capture(run, cleanup, tracked):
    """Validate a worker run and its last cleanup probe. Return observer diagnostics."""
    require(type(tracked) is bool and run['ok'] is True and cleanup['ok'] is True, 'worker capture failed')
    require(run['clock'] == cleanup['clock'] == 'CLOCK_MONOTONIC' and run['node'] == cleanup['node'] == fw.TARGET
            and run['boot_id'] == cleanup['boot_id'], 'worker clock identity')
    raw, inv = run['raw'], run['invocation']
    cg, path = run['cgroup'], run['cgroup_path']
    hooks, maps = raw['audit_hooks'], raw['audit_maps']
    require(inv['cgroup'] == cg == cleanup['cgroup'] and maps['cgroup_configs'] == run['config_map_id']
            == cleanup['config_map_id'] and fw.path_matches(path, run['uid'], run['cid']), 'worker cgroup')
    require(inv['read_ns'][0] >= raw['not_before_ns'] and inv['exit_code'] == 0, 'worker invocation bounds')
    g, exe = raw['generator'], raw['executable']
    subinterval(g['read_ns'], inv['read_ns'])
    require(g['path'] == path == raw['holder']['cgroup'] and
            g['executable'] == {k:exe[k] for k in ('device', 'inode', 'size')} and
            fw.PIN == exe['sha256'] == run['binary_sha256'] and
            all(g[k] == inv[k] for k in ('pid','start_ticks','argv')), 'generator provenance')
    require(len(raw['samples']) == len(run['profiles']) == 3 and len(raw['cri']) == 2, 'worker histories')
    mask = run['profiles'][0]['pod_mask']
    require(mask in ('0-1', '0-7'), 'worker affinity')
    for side, cri in zip(('before', 'after'), raw['cri']):
        require(cri['phase'] == side and [c for c in cri['containers'] if c['cid'] == run['cid']] ==
                [dict(uid=run['uid'], cid=run['cid'], state='CONTAINER_RUNNING', attempt=0)], 'container identity')
    order = [raw['cri'][0]['read_ns'], run['profiles'][0]['read_ns'], inv['read_ns'],
             run['profiles'][2]['read_ns'], raw['cri'][1]['read_ns'], cleanup['read_ns']]
    require(all(a[0] <= a[1] <= b[0] <= b[1] for a, b in zip(order, order[1:])), 'worker observation order')
    result = dict(thread_reads=0, kernel_thread_reads=0, vanished=0)
    for i, phase in enumerate(('before','during','after')):
        r, profile = raw['samples'][i], run['profiles'][i]
        scan, interval = r['sample'], profile['read_ns']
        subinterval(scan['read_ns'], interval)
        require(profile['phase'] == r['phase'] == scan['phase'] == phase and scan['seq'] == i
                and scan['attempt'] == run['attempt'] and scan['boot_id'] == run['boot_id'] == profile['boot_id']
                and scan['node'] == fw.TARGET and scan['clock'] == 'CLOCK_MONOTONIC', 'worker scan identity')
        require(r['cgroup'] == cg == profile['cgroup'] and r['cgroup_path'] == path and
                profile['uid'] == run['uid'] and profile['cid'] == run['cid'], 'profile identity')
        topo = scan['initial']
        require(topo == scan['final'] and topo['reader_mask'] == mask and topo['online'] == profile['online']
                and topo['siblings'] == profile['siblings']
                and {**topo['slices'], 'azure.slice':topo['azure_mask']} == profile['slices']
                and set(profile['slices'].values()) == {mask}, 'profile topology')
        tasks = scan['tasks']
        require(all(fw.in_mask(t['mask'], mask) for t in tasks)
                and r['outside_mask_threads'] == profile['outside_mask_threads'] == 0, 'user thread affinity')
        result['thread_reads'] += len(tasks)
        result['kernel_thread_reads'] += scan['kernel_threads']
        result['vanished'] += len(scan['vanished'])
        result[phase+'_scan_ns'] = scan['read_ns'][1]-scan['read_ns'][0]
        agent = captured_task(tasks, raw['agent'])
        holder = captured_task(tasks, raw['holder'])
        require(agent['cgroup'] == raw['agent']['cgroup']
                and 'pod'+profile['agent_uid'].replace('-', '_')+'.slice/' in agent['cgroup']
                and holder['cgroup'] == path and agent['mask'] == profile['agent_mask']
                == holder['mask'] == profile['pod_mask'] == mask, 'worker process mask')
        if phase == 'during':
            subinterval(interval, inv['read_ns'])
            subinterval(g['read_ns'], [inv['read_ns'][0], interval[0]])
            gen = captured_task(tasks, g)
            require(gen['cgroup'] == path and gen['mask'] == g['mask'] == profile['generator_mask'] == mask
                    and profile['pid'] == g['pid'] and profile['start_ticks'] == g['start_ticks'],
                    'generator identity')
        else:
            counter = r['counters']
            subinterval(counter['read_ns'], interval)
            _, values = decode(counter['data'])
            expected = {key:[v[i] for i in range(8)] for key, v in values.items()}
            require(profile['counters'] == dict(map_id=maps['event_counters'], **expected)
                    and counter['map_id'] == maps['event_counters'], 'counter replay')
        read_maps(r, hooks, maps)
        entry = configuration(r, cg, maps, interval, phase != 'during')
        require(profile['hooks'] == hooks and profile['config_map_id'] == maps['cgroup_configs']
                and (entry is not None) == tracked and profile['entry'] == entry, 'binding replay')
    probe = cleanup['raw']
    read_maps(probe, hooks, maps)
    retained = configuration(probe, cg, maps, cleanup['read_ns'], True)
    require(probe['cgroup_path'] == path and probe['path_absent'] and probe['inode_absent']
            and probe['directories_checked'] > 1 and probe['no_rules'] and cleanup['binding_absent']
            and cleanup['entry_absent'] == (retained is None) and cleanup['retained_config'] == retained,
            'cleanup replay')
    result['retained_config'] = retained is not None
    result['deny_override_present'] = (run['profiles'][0]['entry']['deny_override_present']
                                       if tracked else None)
    return result
