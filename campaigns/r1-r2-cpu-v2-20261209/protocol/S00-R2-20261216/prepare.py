"""Generate an isolated acquisition tree from Q2. Never writes to Q2 or calls Azure."""
from policy_s import *
import shutil,sys
def once(data,a,b):
    require(data.count(a)==1,'source drift: '+a[:30])
    return data.replace(a,b)
def adjusted_verifier():
    s=(Q2/'verify.py').read_text()
    i=s.index("    assert control and")
    j=s.index("    summary=dict(",i)
    s=s[:i]+"""    from policy_s import disposition
    decision_stats=disposition(calls)
    denial=decision_stats['first_denial_ns']
"""+s[j:]
    s=once(s,"first_denial_ns=min(r['hook_ns'] for r in forbidden if r['result']=='kernel_denial')-forbidden[0]['kernel_ns']","first_denial_ns=None if denial is None else denial-min(r['kernel_ns'] for r in forbidden)")
    return s
def generate(out):
    require(out.name==ID and not out.exists(),'need a new empty run ID')
    out.mkdir(parents=True)
    for name in ['binding','capture','host','isolated','kernel','orchestrate','pilot','protect','runtime','socket_check','test_binding','trusted','worker','verify_issuer']:
        shutil.copyfile(Q2/(name+'.py'),out/(name+'.py'))
    for name in ['images.json','scheduler.json']:shutil.copyfile(Q2/name,out/name)
    name=(Q2/'followup/image.txt').read_text().split()[2]
    leaf=dict(name=REF,digest=AGENTS['baseline'],tag=name,original=get(Q2/'leaf.json'),patch='378ab8a23f63c6e977f6d82eb2d64b5e846d8941')
    (out/'leaf.json').write_text(json.dumps(leaf,indent=2)+'\n')
    s=(Q2/'setup.py').read_text()
    s=once(s,'def clean():','from policy_s import clean_snapshot,continuity\ndef clean():')
    s=once(s,"    assert not any(s['data'][k] for k in ('net_rules','file_rules','exec_rules')),'residual rules'","    clean_snapshot(s)")
    (out/'setup.py').write_text(s)
    s=(Q2/'run.py').read_text()
    s=once(s,"    assert time.time()-int((private/'epoch').read_text())<9600","    from controller import check_clock\n    check_clock(private)")
    s=once(s,"    row=dict(slot=slot","    row=dict(series=here.name,slot=slot")
    s=once(s,"    write(d/'agent-after.json',identity())","""    last=identity()
    write(d/'agent-after.json',last)
    # Preserve the first read even if subsequent cleanup succeeds.
    first=json.loads((d/'before.json').read_bytes())
    continuity(first,s)
    clean_snapshot(s)
    time.sleep(2.1)
    final=snapshot()
    write(d/'after-stable.json',final)
    continuity(s,final)
    clean_snapshot(final)
    assert identity()==last
    uid=json.loads((d/'initial.json').read_bytes())['uid']
    assert re.fullmatch('[a-f0-9-]{36}',uid)
    paths=ssh(worker,"sudo -n find /sys/fs/cgroup -type d -name '*"+uid.replace('-','_')+"*'").stdout
    assert not paths.strip()
    write(d/'retired.json',dict(uid=uid,pod_tree_absent=True,agent=last))""")
    s=once(s,"        teardown(d,name)","""        from controller import exported
        exported(d,case)
        teardown(d,name)""")
    (out/'run.py').write_text(s)
    s=(Q2/'controls.py').read_text()
    s=once(s,"    if d.exists():d=d.with_name(case+'-retry')","    assert not d.exists(), 'no implicit control retry'")
    (out/'controls.py').write_text(s)
    (out/'verify.py').write_text(adjusted_verifier())
    for file in out.glob('*.py'):compile(file.read_text(),file.name,'exec')
    return {f.name:sha(f) for f in sorted(out.iterdir())}
if __name__=='__main__':print(json.dumps(generate(Path(sys.argv[1])),indent=2))
