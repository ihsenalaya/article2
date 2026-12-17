"""Pure functions that cut the shared evidence of one concurrent series into one archive per Pod.

Nothing is inferred here. A line is kept for a Pod only if it carries that Pod's own identifier: its pod UID in a
cgroup path, its process identifier (thread group) in a task line, its trial identifier or name in a witness marker,
or its application cgroup in an agent verdict. The output has exactly the format of a sequential trial, so the
sequential audit reads it unchanged.
"""
import json,re
TASK=re.compile(r'^\s*(?P<comm>.+?)-(?P<tid>\d+)\s+(?:\(\s*(?P<tgid>\d+|-+)\)\s+)?\[(?P<cpu>\d+)\]')
STAMP=re.compile(r' (\d+[.]\d{6}): ')
def tgid_of(line):
    m=TASK.match(line)
    if not m or not m['tgid'] or m['tgid'].startswith('-'):return None
    return int(m['tgid'])
def plain(line):
    """Drop the thread group column, giving the sequential trace format."""
    return re.sub(r'^(\s*.+?-\d+\s+)\(\s*(?:\d+|-+)\)\s+',r'\1',line,count=1)
def stamp_ns(line):
    return int(STAMP.search(line)[1].replace('.',''))*1000
def slice_trace(trace,uid,pid):
    """Lines of one Pod. pid is the host process identifier (thread group) of its application, or None."""
    marker=uid.replace('-','_')
    out=[]
    for line in trace:
        if ('cgroup_mkdir:' in line or 'cgroup_rmdir:' in line):
            if marker in line:out.append(plain(line))
            continue
        if pid is None:continue
        if 'sched_process_exec: filename=/probe ' in line:
            if f' pid={pid} ' in line+' ':out.append(plain(line))
            continue
        if 'sys_connect' in line or 'sched_process_exit:' in line:
            if tgid_of(line)==pid:out.append(named(plain(line)))
    return out
def named(line):
    """The kernel labels a line with a cached task name, which is <...> or a stale name when many tasks run. The thread group
    already identifies the process, so the label is replaced by probe only on lines whose thread group is the Pod's application."""
    m=TASK.match(line)
    if m['comm'].strip()=='probe':return line
    return line[:m.start('comm')]+'probe'+line[m.end('comm'):]
def unresolved_names(trace,pid):
    return sum(1 for l in trace if 'sys_connect' in l and tgid_of(l)==pid and TASK.match(l)['comm'].strip()!='probe')
def unattributed_connects(trace):
    """Probe connect lines whose thread group is unknown: the thread group could not be attributed."""
    return sum(1 for l in trace if 'sys_connect' in l and ('probe-' in l or '<...>-' in l) and tgid_of(l) is None)
def split_receivers(rows,name,trial):
    """Rows of one Pod from the merged witness rows of the series, in pilot monotonic order."""
    mine=[r for r in rows if r.get('marker','').startswith((name+'-',trial+'/'))]
    return sorted(mine,key=lambda r:(r['mono'],r['marker']))
def slice_anchors(rows,lo_ns,hi_ns,margin_ns=500_000_000):
    """Contiguous run of anchor samples whose worker timestamps fall inside [lo-margin, hi+margin]."""
    inside=[r['sample'] for r in rows if r['status']=='observed' and lo_ns-margin_ns<=r['t2']['monotonic_ns']<=hi_ns+margin_ns]
    if not inside:return []
    a,b=min(inside),max(inside)
    return [r for r in rows if a<=r['sample']<=b]
def filter_agent_log(lines,name,uid,leaf):
    out=[]
    for l in lines:
        if name in l or uid in l:out.append(l)
        elif leaf is not None and 'startup connect' in l and f' leaf={leaf} ' in l:out.append(l)
    return out
def pid_of(candidates,container):
    """Host process identifier of the application, from the live observations recorded for this Pod."""
    pids=set()
    for c in candidates:
        for side in ('before','after'):
            s=c.get('snapshot',{}).get(side) if isinstance(c.get('snapshot'),dict) else None
            if s and s.get('container')==container:pids.add(s['pid'])
    return pids.pop() if len(pids)==1 else None
def leaf_of(candidates,container):
    leaves=set()
    for c in candidates:
        for side in ('before','after'):
            s=c.get('snapshot',{}).get(side) if isinstance(c.get('snapshot'),dict) else None
            if s and s.get('container')==container:leaves.add(s['leaf'])
    return leaves.pop() if len(leaves)==1 else None
