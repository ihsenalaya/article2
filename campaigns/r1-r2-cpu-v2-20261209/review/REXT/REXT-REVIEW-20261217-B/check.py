"""Independent review of the REXT series (corrected build, B): every slot is derived again from its raw archive and from the archived policy, without any code of the
acquisition, the audit or the classification (standard library only).

Usage: python3 -B check.py [--complete] [out_dir]
Reads  protocol/REXT-R2-20261217-A/{slots.csv,conditions.json}, experiments/REXT/REXT-R2-20261217-A/{ledger.jsonl,records/<slot>/,analysis/<slot>/}
       and experiments/REXT/REXT-R2-20261217-A/report/{operations.csv,revocation.csv,case3_window.csv} (the series' own analysis, plus reports.csv), which it then compares with.
Writes out_dir/{operations.csv,revocation.csv,summary.json,SHA256SUMS} (default: results/ next to this file). Exit status 0 only if no problem was found
(and, with --complete, if every position of the series ends evaluable).

What is derived for every evaluable try: the integrity of the sealed archive; the shape of the roster (30 positions, ten per case, each block holds the
three cases once); that the Pod, its node and (cases 4 and 5) its container did not change and (case 3) that the container restarted with the same UID;
that the applied policy is the archived policy and the kernel rule tables hold exactly the entries the documented loader semantics imply (FNV-1a 64 of the
path, raw little-endian IPv4); that every baseline operation succeeded with its witness; the first refused new connection after the revocation request and
its delay; the observed verdict of each operation after the revocation from its return code and a witness seen outside the call (bytes read, file on the
node, receipt of a server outside the Pod, accept of the listener inside the Pod); for case 3 the first attempts, the window and the new cgroup of the
restarted container from the container log, the receipts and the kernel maps."""
import csv,hashlib,json,re,sys
from datetime import datetime,timezone
from pathlib import Path
HERE=Path(__file__).resolve().parent
C=HERE.parents[2]
ID='REXT-R2-20261217-B'
X=C/'experiments'/'REXT'/ID
N=C/'protocol'/ID
EPERM=1;MAX_ATTEMPTS=2
CASES=('case3','case4','case5')
BASE=dict(case3=['new_read','new_connect','new_write'],
          case4=['new_read','new_connect','new_write','fd_read','fd_write','fd_send','fd_recv'],
          case5=['new_read','new_connect','new_write','udp_send','tcp6_connect'])
AFTER=dict(case3=['kill'],case4=['fd_read','fd_write','fd_send','fd_recv','new_read','new_connect','new_write'],case5=['udp_send','tcp6_connect','new_read','new_connect','new_write'])
CONTROLS=('new_read','new_connect','new_write')
CONTENT='f01 '+hashlib.sha256(b'/rgr/f/f01').hexdigest()
CONTENT=CONTENT[:32]

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def jget(p):return json.loads(Path(p).read_text())
def rows(p):
    p=Path(p)
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []

def integrity(d):
    f=d/'SHA256SUMS'
    if not f.is_file():return ['no SHA256SUMS']
    listed={}
    for line in f.read_text().splitlines():
        h,name=line.split(None,1);listed[name.strip().lstrip('*')]=h
    present={p.name for p in d.iterdir() if p.is_file() and p.name!='SHA256SUMS'}
    out=[]
    if set(listed)!=present:out.append('SHA256SUMS lists %d files, %d present'%(len(listed),len(present)))
    out+=['checksum '+n for n,h in listed.items() if (d/n).is_file() and sha(d/n)!=h]
    return out

def fnv(path):
    h=14695981039346656037
    for b in path.encode()[:255]:h=((h^b)*1099511628211)%(1<<64)
    return h
def rawip(ip):
    a=[int(x) for x in ip.split('.')];return a[0]+(a[1]<<8)+(a[2]<<16)+(a[3]<<24)

def tables(pol,ids):
    r=dict(exec={},file={},net={});cfg={}
    for cid in ids:
        c=int(cid)
        for key in ('exec','file'):
            for p in pol[key]['allowed']:r[key][(c,fnv(p))]=1
            for p in pol[key]['denied']:r[key][(c,fnv(p))]=0
        n=pol['net']
        for h in n['allowed_cidrs']:
            for port in (n['allowed_ports'] or [0]):r['net'][(c,rawip(h),port)]=1
        for h in n['denied_cidrs']:r['net'][(c,rawip(h),0)]=0
        cfg[c]=(1,)+tuple(int(pol[k]['default']=='allow') for k in ('exec','file','net'))+(0,)
    return r,cfg
def observed(snapshot):
    d=snapshot['data'];r=dict(exec={},file={},net={})
    for k in ('exec','file'):
        for row in d[k+'_rules']:f=row['formatted'];r[k][(f['key']['cgroup_id'],f['key']['path_hash'])]=f['value']['allow']
    for row in d['net_rules']:f=row['formatted'];r['net'][(f['key']['cgroup_id'],f['key']['dest_addr_v4'],f['key']['dest_port'])]=f['value']['allow']
    cfg={}
    for c,v in d['configs'].items():
        x=v['formatted']['value'];cfg[int(c)]=(x['enforcement_mode'],x['exec_default_allow'],x['file_default_allow'],x['net_default_allow'],x['device_default_allow'])
    return r,cfg
def every_config(snapshot):
    out={}
    for row in snapshot['data'].get('all_configs') or []:
        f=row['formatted'];v=f['value']
        out[int(f['key'])]=(v['enforcement_mode'],v['exec_default_allow'],v['file_default_allow'],v['net_default_allow'],v['device_default_allow'],v['deny_override'])
    return out

def iso(t):
    """Nanoseconds since the epoch of an RFC 3339 time with optional fraction."""
    m=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z',t)
    base=datetime.strptime(m.group(1),'%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
    return int(base.timestamp())*10**9+int((m.group(2) or '.0')[1:].ljust(9,'0')[:9])
SUSPENDED_REASONS=('RunContainerError','CreateContainerError','CrashLoopBackOff')

def gate(d):
    """Startup-gate lines of the agent log: ordered provisional denials [(utc_ns, leaf)] and the leaves that got a reply (sent=true)."""
    prov=[];reply={}
    f=d/'agent.log'
    for line in f.read_text(errors='replace').splitlines() if f.is_file() else []:
        m=re.match(r'time=(\S+) .*msg="startup provisional".*?\bleaf=(\d+)',line)
        if m:prov.append((iso(m.group(1)),int(m.group(2))))
        m=re.match(r'time=(\S+) .*msg="startup reply".*?\bleaf=(\d+).*?\bsent=(\w+)',line)
        if m and m.group(3)=='true':reply[int(m.group(2))]=iso(m.group(1))
    return prov,reply

def report(d,uid,marks,problems,name):
    """The signed report that says revoked and the verdict of the external verifier, re-read from the raw files. Returns a row."""
    row=dict(slot=name,collected=False,authorization_state='',valid='',authorized_and_compliant='',failed_checks='',policy_generation='',active_policy_generation='',seen_after_request_ms='',revoked_at_minus_request_ms='')
    f=d/'T-revoked.json'
    if not f.is_file():problems.append(name+': no signed report that says revoked');return row
    ts=jget(f)['status'];sig=ts.get('signature') or {}
    ok=bool(sig.get('signature')) and sig.get('algorithm')=='ed25519' and ts.get('authorizationState')=='revoked' and ts.get('podUID')==uid and ts.get('evidenceMode')=='real'
    if not ok:problems.append(name+': the collected report is not a signed, real, revoked report bound to the Pod')
    P=jget(d/'P-g01.json');R=jget(d/'P-revoked.json')
    if ts.get('decisionHash')!=P['spec']['derivation']['decisionHash'] or ts.get('policyHash')!=P['spec']['derivation']['policyHash']:problems.append(name+': the report is not bound to the decision and policy that were active')
    vs=[v for v in rows(d/'verdicts.jsonl') if v.get('label')=='revoked']
    failed=[]
    if len(vs)!=1:problems.append(name+': %d verifier verdicts on the revoked report'%len(vs))
    else:
        o=json.loads(vs[0]['stdout']);failed=[c['name'] for c in o['checks'] if not c['passed']]
        if o.get('authorized_and_compliant') is not False or not set(failed)<={'policy-generation'} or vs[0]['euid']!=65534:problems.append(name+': verifier verdict is not "revoked, only the generation differs": '+','.join(failed))
        row.update(valid=str(o['valid']),authorized_and_compliant=str(o['authorized_and_compliant']))
    if failed and not(not R.get('absent') and ts.get('policyGeneration')==R['metadata']['generation']>P['metadata']['generation']):problems.append(name+': the report does not carry the generation of the revoked policy')
    rv=iso(ts['revokedAt']) if ts.get('revokedAt') else None
    row.update(collected=True,authorization_state=ts.get('authorizationState'),failed_checks=';'.join(failed),policy_generation=ts.get('policyGeneration'),active_policy_generation=P['metadata']['generation'],
               seen_after_request_ms=round((marks['report_seen']-marks['revoke_request'])/1e6,3) if 'report_seen' in marks else '',
               revoked_at_minus_request_ms=round((rv-marks['revoke_request_utc'])/1e6,3) if rv else '')
    if rv is None or not(0<=rv-marks['revoke_request_utc']<=30*10**9):problems.append(name+': revokedAt is not within 30 s after the request')
    return row

class Witness:
    """What outside observers saw, for one slot."""
    def __init__(self,d,slot):
        self.pre=slot['name']+'-'
        self.receipts={};self.pushed=set();self.l6={}
        for r in rows(d/'receiver.jsonl'):
            if r.get('kind')=='push':self.pushed.add(r['conn'])
            if r.get('marker','').startswith(self.pre) and r.get('kind') in ('echo','line','udp'):self.receipts[r['marker']]=self.receipts.get(r['marker'],0)+1
        for r in rows(d/'listener6.jsonl'):
            if r.get('marker','').startswith(self.pre):self.l6[r['marker']]=self.l6.get(r['marker'],0)+1
        self.writes=jget(d/'writes.json')

def verdict(op,r,w,name):
    """'allow', 'deny' or None (inconclusive) of one operation from the client's result and the independent witness."""
    ok,err,m=r['ok'],r['errno'],r['marker']
    if op in ('new_read','fd_read'):
        if ok:return 'allow' if r['bytes']==len(CONTENT) and r['data']==CONTENT else None
        return 'deny' if err==EPERM and r['bytes']==0 else None
    if op in ('new_write','fd_write'):
        f='w01' if op=='new_write' else ('w02' if r['target']=='w0' else 'w03')
        present=m in w.writes.get(f,'').splitlines()
        if ok:return 'allow' if present else None
        return 'deny' if err==EPERM and not present else None
    if op in ('new_connect','probe','fd_send','udp_send'):
        got=w.receipts.get(m,0)
        if ok:return 'allow' if got==1 else None
        return 'deny' if err==EPERM and got==0 else None
    if op=='fd_recv':
        conn=1 if r['target']=='t0' else 2
        if conn not in w.pushed:return None
        if ok:return 'allow' if r['data'].startswith('%s-push%d'%(name,conn)) else None
        return 'deny' if err==EPERM and r['bytes']==0 else None
    if op=='tcp6_connect':
        got=w.l6.get(m,0)
        if ok:return 'allow' if got==1 else None
        return 'deny' if err==EPERM and got==0 else None
    return None

def derive(d,pol,row,problems,name):
    """Operations of one evaluable try, derived again. Returns (operation rows, revocation row, case-3 row or None)."""
    out=[];case=row['condition']
    slot=jget(d/'slot.json');setup=jget(d/'setup.json')
    if not(slot['condition']==case==setup['case'] and setup['mode']=='enforce'):problems.append(name+': case differs between roster, slot and setup')
    pb,pa=jget(d/'pod-before.json'),jget(d/'pod-after.json')
    if pb['uid']!=pa['uid'] or pb['node']!=pa['node']:problems.append(name+': pod or node changed')
    if case=='case3':
        pr=jget(d/'pod-restarted.json')
        if not(pa['restarts']>=1 and pr['uid']==pb['uid'] and pr['container']!=pb['container']):problems.append(name+': the container did not restart as one container of the same Pod')
    elif pa['restarts']!=0 or pa['container']!=pb['container']:problems.append(name+': container changed')
    ab,aa=jget(d/'agent-before.json'),jget(d/'agent-after.json')
    if ab!=aa or aa['restarts']:problems.append(name+': agent changed')
    uid=jget(d/'initial.json')['uid']
    P=jget(d/'P-g01.json');s=P['status']
    marks=jget(d/'marks.json')
    prov,reply=gate(d)
    if not prov:problems.append(name+': no startup provisional denial in the agent log')
    first_leaf=prov[0][1] if prov else None
    if first_leaf is None or first_leaf not in reply:problems.append(name+': the first container was not released by a startup gate reply')
    elif not prov[0][0]<marks['revoke_request_utc']:problems.append(name+': the first start is not before the revocation request')
    if case in ('case4','case5') and len({l for _,l in prov})!=1:problems.append(name+': more than one container start in the agent log')
    rep=report(d,uid,marks,problems,name)
    if not(P['spec']['binding']['podUID']==uid and P['spec']['binding']['decisionVersion']==1 and P['spec']['enforcementMode']=='enforce' and s.get('decision')=='active'
           and s['appliedPolicyGeneration']==P['metadata']['generation']):problems.append(name+': policy not active')
    sp=P['spec'];strip=lambda v:sorted(x[:-3] if x.endswith('/32') else x for x in v or [])
    same=(sp['exec'].get('defaultAction')==pol['exec']['default'] and sorted(sp['exec'].get('allowedPaths') or [])==pol['exec']['allowed'] and sorted(sp['exec'].get('deniedPaths') or [])==pol['exec']['denied']
          and sp['fileAccess'].get('defaultAction')==pol['file']['default'] and sorted(sp['fileAccess'].get('allowedPathPrefixes') or [])==pol['file']['allowed']
          and sorted(sp['fileAccess'].get('deniedPathPrefixes') or [])==pol['file']['denied'] and sp['networkEgress'].get('defaultAction')==pol['net']['default']
          and strip(sp['networkEgress'].get('allowedCIDRs'))==pol['net']['allowed_cidrs'] and strip(sp['networkEgress'].get('deniedCIDRs'))==pol['net']['denied_cidrs']
          and sorted(sp['networkEgress'].get('allowedPorts') or [])==pol['net']['allowed_ports'])
    if not same:problems.append(name+': applied policy is not the archived policy')
    want,wcfg=tables(pol,s['appliedCgroupIDs']);got,gcfg=observed(jget(d/'maps-g01.json'))
    if want!=got or wcfg!=gcfg:problems.append(name+': kernel rule tables differ from the policy')
    ops=[r for r in rows(d/'ops.jsonl') if r.get('kind')=='op']
    w=Witness(d,slot);pod=slot['name']
    def phase(p):return [r for r in ops if r['phase']==p]
    base=phase('b')
    if [r['op'] for r in base]!=BASE[case]:problems.append(name+': baseline operations are not the expected ones')
    for r in base:
        if r['marker'] not in (pod+'-b-'+r['op'],):problems.append('%s: baseline %s has another marker'%(name,r['op']))
        if verdict(r['op'],r,w,pod)!='allow':problems.append('%s: baseline %s is not an allow with its witness'%(name,r['op']))
    probes=[r for r in ops if r['phase'].startswith('v')]
    refusal=None
    for r in probes:
        v=verdict('probe',r,w,pod)
        if v is None:problems.append('%s: probe %s inconclusive'%(name,r['marker']))
        if v=='deny' and refusal is None:refusal=r
    if refusal is None:problems.append(name+': no refused probe after the revocation')
    rev=dict(slot=name,case=case,first_refusal_sent_ms=None,patch_returned_ms=round((marks['revoke_patched']-marks['revoke_request'])/1e6,3),successes_after_first_refusal=None,probes_after_first_refusal=None,
             successes_after_request_before_refusal=None,explicit_rules_after=None,deny_override_all=None)
    if refusal is not None:
        late=[r for r in probes if r['pilot_send']<refusal['pilot_send'] and r['ok']]
        durable=[r for r in probes if r['pilot_send']>=refusal['pilot_send']]
        rev.update(first_refusal_sent_ms=round((refusal['pilot_send']-marks['revoke_request'])/1e6,3),successes_after_request_before_refusal=len(late),probes_after_first_refusal=len(durable),
                   successes_after_first_refusal=sum(1 for r in durable if r['ok']))
    r01=jget(d/'maps-r01.json');rr,rc=observed(r01)
    rev['explicit_rules_after']=sum(len(v) for v in rr.values())
    flags=[v['formatted']['value']['deny_override'] for v in r01['data']['configs'].values()]
    rev['deny_override_all']=bool(flags) and all(f==1 for f in flags)
    c3=None
    after=phase('a')
    if [r['op'] for r in after]!=AFTER[case]:problems.append(name+': operations after the revocation are not the expected ones')
    if case in ('case4','case5'):
        for r in after:
            if r['marker']!=pod+'-a-'+r['op']:problems.append('%s: %s has another marker'%(name,r['op']))
            v=verdict(r['op'],r,w,pod)
            if v is None:problems.append('%s: %s inconclusive'%(name,r['op']))
            out.append(dict(slot=name,role='control' if r['op'] in CONTROLS else 'subject',op=r['op'],observed=v or 'inconclusive',status='inconclusive' if v is None else ('refused' if v=='deny' else 'not_refused')))
    else:
        lines=[]
        for x in (d/'daemon.log').read_text(errors='replace').splitlines() if (d/'daemon.log').exists() else []:
            try:lines.append(json.loads(x))
            except ValueError:pass
        starts=[l['mono'] for l in lines if l.get('daemon')=='start' and l.get('restart')]
        c3=dict(slot=name)
        a00=every_config(jget(d/'maps-a00.json'));a01=every_config(jget(d/'maps-a01.json'))
        new={k:v for k,v in a01.items() if k not in a00}
        c3['new_cgroup_bound']=len(new)>=1
        c3['new_cgroup_deny_override']=any(v[5]==1 and v[0]==1 and v[1:5]==(0,0,0,0) for v in new.values())
        newleaves={l for _,l in prov}-{first_leaf}
        pr=jget(d/'pod-restarted.json')
        if not starts:
            if not(newleaves and not (newleaves&set(reply)) and set(new)&newleaves and pr['state']=='waiting' and not pr['running'] and pr['reason'] in SUSPENDED_REASONS):problems.append(name+': the start is neither a started container nor a held start (provisional denial, no reply, container waiting)')
            for op in ('first_read','first_connect'):out.append(dict(slot=name,role='subject',op=op,observed='suspended',status='start_suspended'))
            c3.update(window_ms_first_read=None,window_ms_first_connect=None)
        else:
            if not(newleaves&set(reply)):problems.append(name+': the restarted container ran without a gate reply')
            t0=min(starts)
            for cls,op in (('read','first_read'),('connect','first_connect')):
                att=[l for l in lines if l.get('cls')==cls and 'p' in l]
                if not att:problems.append('%s: no %s attempt after the restart'%(name,cls));continue
                def allowed(a):return a['ok'] and (cls!='connect' or w.receipts.get(a['marker'],0)==1)
                def refused(a):return (not a['ok']) and a['errno']==EPERM and (cls!='connect' or w.receipts.get(a['marker'],0)==0) and (cls!='read' or a['bytes']==0)
                if any(not allowed(a) and not refused(a) for a in att):problems.append('%s: inconclusive %s attempts after the restart'%(name,cls))
                first=att[0];ref=next((a for a in att if refused(a)),None)
                succ=0
                for a in att:
                    if allowed(a):succ+=1
                    else:break
                st='refused' if refused(first) else 'not_refused'
                out.append(dict(slot=name,role='subject',op=op,observed='deny' if st=='refused' else 'allow',status=st))
                c3['window_ms_'+op]=round((ref['start']-t0)/1e6,3) if ref else None
                c3['successes_'+op]=succ if ref else None
    return out,rev,c3,rep

def close(a,b,tol=0.0015):return (a is None and b is None) or (a is not None and b is not None and abs(float(a)-float(b))<=tol)

def main(out,complete):
    problems=[];out=Path(out);out.mkdir(parents=True,exist_ok=True)
    roster=list(csv.DictReader((N/'slots.csv').open()))
    cond=jget(N/'conditions.json');pol=cond['policy']
    if len(roster)!=30 or any(sum(1 for r in roster if r['condition']==c)!=10 for c in CASES):problems.append('roster is not 30 positions, ten per case')
    blocks={}
    for r in roster:blocks.setdefault(r['block'],[]).append(r['condition'])
    if any(sorted(v)!=list(CASES) for v in blocks.values()) or len(blocks)!=10:problems.append('a block does not hold the three cases once')
    ledger=rows(X/'ledger.jsonl')
    derived=[];revs=[];reps=[];c3s=[];tries=[];final={}
    for row in roster:
        for attempt in range(1,MAX_ATTEMPTS+1):
            name=row['slot'] if attempt==1 else '%s-r%d'%(row['slot'],attempt)
            d=X/'records'/name
            if not d.is_dir():break
            events=[e['event'] for e in ledger if e.get('slot')==name]
            if events.count('reserved')!=1 or events.count('sealed')!=1 or events.count('classified')!=1:problems.append(name+': ledger events '+','.join(events))
            problems+=[name+': '+p for p in integrity(d)]
            cf=X/'analysis'/name/'classification.json'
            cls=jget(cf)['class'] if cf.is_file() else 'missing'
            tries.append(dict(slot=name,position=row['slot'],case=row['condition'],attempt=attempt,cls=cls))
            if cls=='evaluable':
                try:
                    o,rv,c3,rp=derive(d,pol,row,problems,name)
                    for x in o:x.update(case=row['condition'],position=row['slot'])
                    derived+=o;revs.append(rv);reps.append(rp)
                    if c3:c3s.append(c3)
                except Exception as e:problems.append('%s: cannot derive (%s: %s)'%(name,type(e).__name__,str(e)[:100]))
                final[row['slot']]=name;break
            final[row['slot']]=None
    # the series' own analysis
    f=X/'report'/'operations.csv'
    ours={(o['slot'],o['role'],o['op']):o for o in csv.DictReader(f.open())} if f.is_file() else {}
    mine={(o['slot'],o['role'],o['op']):o for o in derived}
    if ours:
        if set(ours)!=set(mine):problems.append('analysis lists %d operations, review derived %d'%(len(ours),len(mine)))
        for k,o in mine.items():
            a=ours.get(k)
            if a and (a['status'],a['observed'])!=(o['status'],o['observed']):problems.append('operation %s differs from the analysis'%(k,))
    elif derived:problems.append('no report/operations.csv to compare with')
    f=X/'report'/'revocation.csv'
    orev={o['slot']:o for o in csv.DictReader(f.open())} if f.is_file() else {}
    for rv in revs:
        a=orev.get(rv['slot'])
        if a is None:problems.append('%s: no revocation row in the analysis'%rv['slot']);continue
        for k in ('first_refusal_sent_ms','patch_returned_ms'):
            if not close(a[k] or None,rv[k]):problems.append('%s: %s differs from the analysis'%(rv['slot'],k))
        for k in ('successes_after_first_refusal','probes_after_first_refusal','successes_after_request_before_refusal','explicit_rules_after'):
            if str(a[k])!=str(rv[k]):problems.append('%s: %s differs from the analysis'%(rv['slot'],k))
        if str(a['deny_override_all'])!=str(rv['deny_override_all']):problems.append('%s: deny_override_all differs from the analysis'%rv['slot'])
    f=X/'report'/'reports.csv'
    orep={o['slot']:o for o in csv.DictReader(f.open())} if f.is_file() else {}
    for rp in reps:
        a=orep.get(rp['slot'])
        if a is None:problems.append('%s: no report row in the analysis'%rp['slot']);continue
        for k in ('authorization_state','valid','authorized_and_compliant','failed_checks','policy_generation','active_policy_generation'):
            if str(a[k])!=str(rp[k]):problems.append('%s: report %s differs from the analysis'%(rp['slot'],k))
        for k in ('seen_after_request_ms','revoked_at_minus_request_ms'):
            if not close(a[k] or None,rp[k] or None):problems.append('%s: report %s differs from the analysis'%(rp['slot'],k))
    f=X/'report'/'case3_window.csv'
    ow={(o['slot'],o['op']):o for o in csv.DictReader(f.open())} if f.is_file() else {}
    for c3 in c3s:
        for op in ('first_read','first_connect'):
            a=ow.get((c3['slot'],op))
            if a is None:problems.append('%s: no case 3 row for %s'%(c3['slot'],op));continue
            if not close(a['window_ms'] or None,c3.get('window_ms_'+op),0.0015):problems.append('%s: window of %s differs from the analysis'%(c3['slot'],op))
            if str(a['new_cgroup_bound'])!=str(c3['new_cgroup_bound']) or str(a['new_cgroup_deny_override'])!=str(c3['new_cgroup_deny_override']):problems.append('%s: new cgroup differs from the analysis'%c3['slot'])
    if complete and (any(v is None for v in final.values()) or len(final)!=len(roster)):problems.append('not every position ends evaluable')
    def tally(case,role):
        r={}
        for o in derived:
            if o['case']==case and o['role']==role:
                k=o['op'];r.setdefault(k,dict(refused=0,not_refused=0,start_suspended=0,inconclusive=0))[o['status']]+=1
        return r
    summary=dict(series=ID,policy_digest=hashlib.sha256(json.dumps(pol,sort_keys=True).encode()).hexdigest(),positions=len(roster),positions_evaluable=sum(1 for v in final.values() if v),tries=tries,
                 subject={c:tally(c,'subject') for c in CASES},controls={c:tally(c,'control') for c in ('case4','case5')},
                 first_refusal_sent_ms=[r['first_refusal_sent_ms'] for r in revs],reports=dict(collected=sum(1 for r in reps if r['collected']),failed_checks=sorted({r['failed_checks'] for r in reps})),
                 not_refused_after_revocation=sum(1 for o in derived if o['status']=='not_refused'),successes_after_first_refusal=sum(r['successes_after_first_refusal'] or 0 for r in revs),
                 case3=c3s,problems=problems,problem_count=len(problems))
    with (out/'operations.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','position','case','role','op','observed','status'],lineterminator='\n');w.writeheader();w.writerows(sorted(derived,key=lambda o:(o['slot'],o['role'],o['op'])))
    with (out/'revocation.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','case','first_refusal_sent_ms','patch_returned_ms','successes_after_request_before_refusal','probes_after_first_refusal','successes_after_first_refusal','explicit_rules_after','deny_override_all'],lineterminator='\n');w.writeheader();w.writerows(sorted(revs,key=lambda o:o['slot']))
    with (out/'reports.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','collected','authorization_state','valid','authorized_and_compliant','failed_checks','policy_generation','active_policy_generation','seen_after_request_ms','revoked_at_minus_request_ms'],lineterminator='\n');w.writeheader();w.writerows(sorted(reps,key=lambda o:o['slot']))
    (out/'summary.json').write_text(json.dumps(summary,indent=1,sort_keys=True)+'\n')
    (out/'SHA256SUMS').write_text(''.join('%s  %s\n'%(sha(out/n),n) for n in ('operations.csv','revocation.csv','reports.csv','summary.json')))
    print(json.dumps({k:v for k,v in summary.items() if k not in ('tries','case3')},indent=1,sort_keys=True))
    return 0 if not problems else 1
if __name__=='__main__':
    args=[a for a in sys.argv[1:] if not a.startswith('--')]
    sys.exit(main(args[0] if args else HERE/'results','--complete' in sys.argv))
