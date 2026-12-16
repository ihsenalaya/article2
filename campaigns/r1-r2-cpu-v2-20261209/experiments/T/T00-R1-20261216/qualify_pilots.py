from analyze import *
tool=Path(sys.argv[1]).resolve()
assert sha(tool)+'  images/verify-evidence' in (frozen/'checks/binaries.sha256').read_text().splitlines()
result={}
env=load(here/'enrolled.json')
for i,case in enumerate(['other','retired','counter'],1):
    tag=f'check-{i:02d}'
    d=here/'calibration'/tag
    subprocess.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=d,check=True)
    for phase in ('before','after'):
        ctl=load(here/'between'/f'{tag}-{phase}.json')
        assert ctl['idle'] and all(ctl[k]==env[k] and ctl[k]['restarts']==0 for k in ('agent','signer'))
        assert not any(ctl['snapshot']['data'][k] for k in ('exec_rules','file_rules','net_rules'))
    row,events=audit(d,tool)
    assert row['positive'] and row['case']==case and row['outcome']=='expected_rejection'
    result[tag]=dict(case=case,reason=row['reason'],positive=True,exchanges=row['exchanges'],bounded=sum(x['usable_50ms'] for x in events))
dest=here/'qualified.json'
if dest.exists():assert load(dest)==result
else:dest.write_text(json.dumps(result,indent=2)+'\n')
print(result)
