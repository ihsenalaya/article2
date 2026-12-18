"""RuntimeGuard-specific helpers of the audit (kernel rule tables the policy implies, the applied policy, the agent counters). Unchanged from E6."""
import json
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


def counters(status):
    b=status['behavior']
    keys=('execAllowed','execDenied','fileOpenAllowed','fileOpenDenied','connectAllowed','connectDenied','deviceAccessAllowed','deviceAccessDenied')
    return {k:int(b.get(k,0)) for k in keys}
