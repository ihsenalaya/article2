"""F4 host observer. One fixed-count exec in the specified test Pod, no BPF writes."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import UUID

import worker as w
from worker import now, require

CG = Path('/sys/fs/cgroup')
PROC = Path('/proc')
BPF = '/usr/sbin/bpftool'
HOOKS = ('trace_execve', 'trace_open', 'trace_openat', 'trace_connect')
RULES = ('exec_rules', 'file_rules', 'net_rules')
MAPS = ('cgroup_configs', 'event_counters', *RULES)
DEFAULTS = ('exec_default_allow', 'file_default_allow', 'net_default_allow', 'device_default_allow')
PIN = '54ece17f83bae2590c1bdf834c70d2d30b670c6eee01bda24c7ca05e6f8a820e'
TARGET = 'runtimeguard-worker-a'


def bpf(*args):
    return w.command(BPF, '-j', *args)


def select(d, fields):
    return {k: d[k] for k in fields if k in d}


def attached(raw):
    """Check all four audit tracepoints and resolve maps only through their program IDs."""
    progs = [select(p, ('id', 'type', 'name', 'tag', 'map_ids')) for p in bpf('prog', 'show')
             if p.get('name') in HOOKS and p['type'] == 'tracepoint']
    raw['programs'] = progs
    hooks = {p['name']: p['id'] for p in progs}
    require(len(progs) == len(set(hooks.values())) == 4, 'four unique audit programs required')
    links = [select(l, ('id', 'type', 'prog_id', 'attach_type'))
             for l in bpf('link', 'show') if l.get('prog_id') in hooks.values()]
    raw['links'] = links
    active = {l['prog_id'] for l in links}
    if active != set(hooks.values()):
        # Older perf attachments do not necessarily expose a BPF link.
        perf = [select(p, ('prog_id', 'type', 'tracepoint'))
                for p in bpf('perf', 'show') if p.get('prog_id') in hooks.values()]
        raw['perf'] = perf
        active.update(p['prog_id'] for p in perf)
    require(active == set(hooks.values()), 'audit tracepoint attachments not confirmed')
    linked = {i for p in progs for i in p['map_ids']}
    records = [select(m, ('id', 'type', 'name', 'max_entries', 'bytes_key', 'bytes_value'))
               for m in bpf('map', 'show') if m['id'] in linked and m.get('name') in MAPS]
    raw['maps'] = records
    maps = {m['name']: m['id'] for m in records}
    require(len(records) == len(MAPS) and set(maps) == set(MAPS), 'unexpected linked maps')
    require(all({maps['event_counters'], maps['cgroup_configs']} <= set(p['map_ids'])
                for p in progs), 'different audit maps')
    expected_rule = dict(trace_execve='exec_rules', trace_open='file_rules',
                         trace_openat='file_rules', trace_connect='net_rules')
    require(all(maps[expected_rule[p['name']]] in p['map_ids'] for p in progs),
            'audit rule map mismatch')
    require(all((m['type'] == 'percpu_array' and m['max_entries'] == 4)
                if m['name'] == 'event_counters' else m['type'] == 'hash'
                for m in records), 'map type mismatch')
    return hooks, maps


def map_rows(mid, cg, rule=False):
    """A successful whole-map read distinguishes a missing OFF key from a read failure."""
    start = now()
    data = bpf('map', 'dump', 'id', str(mid))
    times = [start, now()]
    require(type(data) is list, 'map enumeration failed')
    match, keys = [], []
    for row in data:
        key = row.get('formatted', row)['key']
        if rule:
            key = key['cgroup_id'] if isinstance(key, dict) else key[:8]
        keys.append(w.number(key))
        if keys[-1] == cg:
            match.append(row)
    if not rule:
        require(len(match) <= 1, 'repeated cgroup key')
    return dict(map_id=mid, read_ns=times, matched=match, count=len(data), cgroup_keys=keys,
                sha256=hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest())


def config(row, cg):
    item = row.get('formatted', row)
    require(w.number(item['key']) == cg, 'configuration key mismatch')
    value = item['value']
    flags = ('enforcement_mode', *DEFAULTS, 'benchmark_mode')
    if isinstance(value, dict):
        fields = {k: w.number(value[k]) for k in flags}
        # In QCPU 1da5ef67 the last two bytes are padding. Do not treat
        # padding as an observed deny_override field from a later ABI.
        override = w.number(value['deny_override']) if 'deny_override' in value else None
    else:
        require(type(value) is list and len(value) == 8, 'unexpected cgroup ABI')
        fields = dict(zip(flags, (w.number(x) for x in value[:6])))
        require(all(w.number(v) == 0 for v in value[6:]), 'nonzero QCPU padding')
        override = None
    require(all(n in (0, 1) for n in (fields[k] for k in flags[:-1])), 'non-boolean mode')
    return dict(cgroup=cg, **fields, mode='audit' if not fields['enforcement_mode'] else 'enforce',
                deny_override_present=override is not None, deny_override=0 if override is None else override)


def binding(raw, maps, cg, rules=True):
    rows = raw['config'] = map_rows(maps['cgroup_configs'], cg)
    if rules:
        raw['rules'] = {k: map_rows(maps[k], cg, True) for k in RULES}
    if not rows['matched']:
        return None
    entry = config(rows['matched'][0], cg)
    if rules:
        entry['policy_matches'] = (entry['mode'] == 'audit' and entry['benchmark_mode'] == 0 and
                                   entry['deny_override'] == 0 and all(entry[k] == 0 for k in DEFAULTS)
                                   and all(not r['matched'] for r in raw['rules'].values()))
    return entry


def counter_values(raw, mid):
    t = now()
    source = bpf('map', 'dump', 'id', str(mid))
    raw['counters'] = dict(map_id=mid, read_ns=[t, now()], data=source)
    _, per_cpu = w.decode(source)
    return dict(map_id=mid, **{k: [values[i] for i in range(8)] for k, values in per_cpu.items()})


def validate(req):
    for k in ('uid', 'agent_uid'):
        require(str(UUID(req[k])) == req[k], 'invalid Pod UID')
    require(req['uid'] != req['agent_uid'] and re.fullmatch(r'[a-f0-9]{64}', req['cid']),
            'invalid container identity')
    require(re.fullmatch('run-rgs-f4-[a-f0-9]{12}', req['namespace']), 'unexpected namespace')
    require(req['user_mask'] in ('0-1', '0-7') and req['observation'] in ('ON', 'OFF'), 'invalid profile')
    if req['op'] == 'run':
        require(req['argv'] in [['/perf-workload', '--op=exec', '--n=1500', '--concurrency='+str(n)]
                                for n in (1, 2, 4, 8)], 'unexpected invocation')


def path_matches(path, uid, cid):
    return (path.startswith('/kubepods.slice/') and '..' not in path and
            path.endswith('pod' + uid.replace('-', '_') + '.slice/cri-containerd-' + cid + '.scope'))


def in_mask(mask, expected):
    for subset in mask.split(','):
        ends = subset.split('-')
        if not (1 <= len(ends) <= 2 and all(x.isdecimal() for x in ends)
                and 0 <= int(ends[0]) <= int(ends[-1]) <= int(expected[-1])):
            return False
    return True


def agent_and_app(sample, req, mid, raw):
    agent = w.find_agent(sample, str(mid))
    require('pod' + req['agent_uid'].replace('-', '_') + '.slice/' in agent['cgroup'], 'agent UID')
    tasks = sample['tasks']
    app = [p for p in tasks if p['pid'] == p['tid'] and path_matches(p['cgroup'], req['uid'], req['cid'])]
    require(app, 'no test process in Pod cgroup')
    path = app[0]['cgroup']
    require(all(p['cgroup'] == path for p in app), 'several matched cgroups')
    if 'holder' not in raw:
        require(len(app) == 1, 'expected one waiting process')
        leader = app[0]
        proc = PROC / str(leader['pid'])
        cmd = (proc/'cmdline').read_bytes().strip(b'\x00').split(b'\x00')
        require(cmd in ([b'/bin/sleep', b'3600'], [b'sleep', b'3600']), 'expected sleep command')
        raw.update(agent=agent, holder=w.leader(leader))
    require(agent == raw['agent'] and raw['holder'] in [w.leader(p) for p in app], 'process changed')
    mask = next(p['mask'] for p in app if p['pid'] == raw['holder']['pid'])
    agent_mask = next(p['mask'] for p in tasks if p['pid'] == p['tid'] == agent['pid'])
    cg = (CG / path[1:]).stat().st_ino
    return path, cg, agent_mask, mask


def file_key(f):
    s = os.fstat(f.fileno())
    return dict(device=s.st_dev, inode=s.st_ino, size=s.st_size)


def binary(holder):
    proc = PROC / str(holder['pid'])
    require(w.profile.identity(proc) == (holder['start_ticks'], False, False), 'sleep changed')
    with (proc/'root/perf-workload').open('rb') as exe:
        result = dict(**file_key(exe), sha256=hashlib.sha256(exe.read()).hexdigest())
    require(w.profile.identity(proc) == (holder['start_ticks'], False, False), 'sleep exited')
    return result


def detect(group, command, executable, launch):
    """Find the exec process through the leaf, without waiting for command completion."""
    path = '/' + group.relative_to(CG).as_posix()
    args = [a.encode('ascii') for a in command]
    deadline = now() + 10*w.NS
    while launch.poll() is None and now() < deadline:
        for pid in (group/'cgroup.procs').read_text().split():
            start = now()
            p = PROC/pid
            try:
                if (p/'cmdline').read_bytes().rstrip(b'\0').split(b'\0') != args:
                    continue
                ticks, kernel, exited = w.profile.identity(p)
                if exited or kernel:
                    continue
                with (p/'exe').open('rb') as f:
                    key = file_key(f)
                require(all(executable[k] == v for k, v in key.items()), 'generator inode mismatch')
                require(w.profile.read(p/'cgroup') == '0::'+path, 'generator cgroup')
                mask = w.profile.affinity(p/'status')
                if w.profile.identity(p) != (ticks, False, False):
                    continue
                return dict(pid=int(pid), start_ticks=ticks, mask=mask, path=path, executable=key,
                            read_ns=[start, now()], argv=command)
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
        time.sleep(0.001)
    raise ValueError('generator process not observed')

def photograph(req, out, phase):
    seq = len(out['profiles'])
    start = now()
    raw = out['raw']
    record = dict(phase=phase)
    raw['samples'].append(record)
    sample = record['sample'] = w.photo(req['session'], phase, req['attempt'], seq)
    require(sample['node'] == TARGET and sample['boot_id'] == out['boot_id'], 'node or boot changed')
    require(sample['initial'] == sample['final'], 'profile changed during scan')
    topo = sample['initial']
    slices = dict(topo['slices'])
    slices['azure.slice'] = topo['azure_mask']
    expected = req['user_mask']
    outside = sum(not in_mask(p['mask'], expected) for p in sample['tasks'])
    record['outside_mask_threads'] = outside
    hooks, maps = attached(record)
    if phase == 'before':
        raw['audit_hooks'], raw['audit_maps'] = hooks, maps
    require(hooks == raw['audit_hooks'] and maps == raw['audit_maps'], 'audit map or hook changed')
    path, cg, agent_mask, pod_mask = agent_and_app(sample, req, maps['event_counters'], raw)
    record.update(cgroup=cg, cgroup_path=path)
    if phase == 'before':
        out.update(cgroup_path=path, cgroup=cg, config_map_id=maps['cgroup_configs'])
    require(out['cgroup_path'] == path and out['cgroup'] == cg, 'cgroup changed')
    entry = binding(record, maps, cg, rules=phase != 'during')
    obs = dict(phase=phase, boot_id=sample['boot_id'], uid=req['uid'], cid=req['cid'], cgroup=cg,
               agent_uid=req['agent_uid'], online=topo['online'], siblings=topo['siblings'], slices=slices,
               agent_mask=agent_mask, pod_mask=pod_mask, outside_mask_threads=outside, mode='audit',
               hooks=hooks, lookup_complete=True, config_map_id=maps['cgroup_configs'], entry=entry)
    if phase == 'during':
        g = raw['generator']
        obs.update(pid=g['pid'], start_ticks=g['start_ticks'], generator_mask=g['mask'])
        require(any(p['pid'] == p['tid'] == g['pid'] and p['cgroup'] == path and p['mask'] == g['mask']
                    and p['start_ticks'] == g['start_ticks'] for p in sample['tasks']), 'generator scan')
    else:
        obs['counters'] = counter_values(record, maps['event_counters'])
    obs['read_ns'] = [start, now()]
    out['profiles'].append(obs)
    require(topo['online'] == '0-7' and topo['siblings'] == '0-1' and outside == 0 and
            {topo['reader_mask'], agent_mask, pod_mask, *slices.values()} == {expected}, 'CPU mask mismatch')
    if req['op'] == 'run':
        if req['observation'] == 'OFF':
            require(entry is None, 'unexpected OFF entry')
        else:
            require(entry is not None, 'missing ON entry')
            reference = out['profiles'][0]['entry']
            require(all(entry[k] == reference[k] for k in entry if k != 'policy_matches'), 'map values changed')
            if phase != 'during':
                require(entry['policy_matches'], 'ON policy map mismatch')
    return obs


def read_cri(req, raw, phase):
    times, items = w.containers(req['namespace'])
    raw['cri'].append(dict(phase=phase, read_ns=times, containers=items))
    matched = [r for r in items if r['cid'] == req['cid'] and r['uid'] == req['uid']]
    require(len(matched) == 1 and matched[0]['state'] == 'CONTAINER_RUNNING'
            and matched[0]['attempt'] == 0, 'workload CRI identity')


def invoke(req, out):
    raw = out['raw']
    target = req.get('not_before_ns', 0)
    require(type(target) is int and 0 <= target <= now()+15*w.NS, 'invocation deadline')
    raw['not_before_ns'] = target
    while now() < target:
        time.sleep(max(0, target-now())/w.NS)
    inv = out['invocation'] = dict(argv=req['argv'], target='/bin/true', cgroup=out['cgroup'])
    start = now()
    cmd = [*w.CRI, 'exec', req['cid'], *req['argv']]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    problem = None
    try:
        g = raw['generator'] = detect(CG/out['cgroup_path'][1:], req['argv'], raw['executable'], proc)
        inv.update(pid=g['pid'], start_ticks=g['start_ticks'])
        require(g['mask'] == req['user_mask'], 'generator affinity')
        photograph(req, out, 'during')
    except Exception as exc:
        problem = exc
    # Always return the raw work result even if the observer failed.
    try:
        stdout, stderr = proc.communicate(timeout=90)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        stdout, stderr = proc.communicate()
        problem = exc
    inv.update(exit_code=proc.returncode, read_ns=[start, now()])
    out.update(stdout_b64=base64.b64encode(stdout).decode('ascii'),
               stderr_b64=base64.b64encode(stderr).decode('ascii'))
    photograph(req, out, 'after')
    read_cri(req, raw, 'after')
    if problem is not None:
        raise problem
    require(proc.returncode == 0, 'generator driver failed')


def cleanup(req, out):
    start = now()
    raw = out['raw']
    cg = req['cgroup']
    require(type(cg) is int and cg > 0, 'cleanup cgroup')
    _, maps = attached(raw)
    require(req['config_map_id'] == maps['cgroup_configs'], 'cleanup map identity')
    entry = binding(raw, maps, cg)
    no_rules = all(not v['matched'] for v in raw['rules'].values())
    path = req['cgroup_path']
    require(path_matches(path, req['uid'], req['cid']), 'cleanup path')
    path_absent = not (CG/path[1:]).exists()
    # A revoked QCPU entry can persist in cgroup_configs for a dead cgroup.
    # Record that exact entry. Also check path and inode against the live tree.
    def fail(error):
        raise error
    seen = 0
    present = False
    for root, dirs, files in os.walk(CG, onerror=fail):
        try:
            if os.stat(root).st_ino == cg:
                present = True
            seen += 1
        except FileNotFoundError:
            continue
    require(seen > 1, 'empty cgroup tree')
    raw.update(path_absent=path_absent, inode_absent=not present, directories_checked=seen,
               no_rules=no_rules, cgroup_path=path)
    inert = entry is None or entry['policy_matches']
    out.update(cgroup=cg, config_map_id=maps['cgroup_configs'], entry_absent=entry is None,
               retained_config=entry, binding_absent=path_absent and not present and no_rules and inert,
               read_ns=[start, now()])


def observe(req, out):
    out.update(w.stamp())
    require(out['node'] == TARGET, 'unexpected host')
    if req['op'] == 'stamp':
        return
    if req['op'] == 'cleanup':
        cleanup(req, out)
        return
    require(req['op'] in ('inspect', 'run'), 'unknown operation')
    validate(req)
    raw = out['raw']
    raw.update(cri=[], samples=[])
    out.update(profiles=[], uid=req['uid'], cid=req['cid'], attempt=req['attempt'])
    read_cri(req, raw, 'before')
    photograph(req, out, 'before')
    raw['executable'] = binary(raw['holder'])
    out['binary_sha256'] = raw['executable']['sha256']
    require(out['binary_sha256'] == PIN, 'unexpected workload executable')
    if req['op'] == 'run':
        invoke(req, out)


def main():
    out = dict(ok=False, raw={})
    try:
        req = json.loads(sys.stdin.readline())
        observe(req, out)
        out['ok'] = True
    except Exception as exc:
        reason = type(exc).__name__
        if type(exc) is ValueError and re.fullmatch(r'[\w -]{1,125}', str(exc)):
            reason += ' '+str(exc)
        elif isinstance(exc, subprocess.CalledProcessError):
            reason += ' '+Path(exc.cmd[0]).name+' '+str(exc.returncode)
        elif isinstance(exc, OSError):
            reason += ' errno '+str(exc.errno)
        tb = exc.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        out.update(reason=reason, at=tb.tb_frame.f_code.co_name, line=tb.tb_lineno)
    w.emit(**out)


if __name__ == '__main__':
    main()
