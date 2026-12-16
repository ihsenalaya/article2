"""Private archive verification. Write a counts-only statement after all checks pass."""
import os,hashlib,json,re
from pathlib import Path
x=Path(os.environ['X']); r=Path(os.environ['R'])
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
report={}
for k in ('controls','calibration','records','challenges'):
    counter=dict(original_traces=0,original_manifest_files=0)
    for f in sorted((x/k).glob('*/custody.json')):
        d=f.parent
        obj=json.loads(f.read_bytes())
        h=obj['original_sha256']; p=r/'vault'/h
        assert sha(p)==h
        raw=json.loads(p.read_bytes())
        lines=[re.sub('uservaddr: [a-fA-F0-9]+','uservaddr: withheld',z) if 'sys_connect(' in z else z for z in raw['trace'] if 'sys_connect(' not in z or 'probe-' in z]
        assert len(raw['trace'])-len(lines)==obj['unrelated_calls_removed']
        raw['trace']=lines
        assert raw==json.loads((d/'trace-end.json').read_bytes())
        counter['original_traces']+=1
        if 'original_manifest_sha256' not in obj:continue
        manifest=d/'original.sha256'
        assert sha(manifest)==obj['original_manifest_sha256']
        for line in manifest.read_text().splitlines():
            want,name=line.split('  ',1)
            assert Path(name).name==name
            assert sha(p if name=='trace-end.json' else d/name)==want,(d.name,name)
            counter['original_manifest_files']+=1
    report[k]=counter
print(report)
if (r/'finished').exists():
    assert len(list((x/'records').iterdir()))==report['records']['original_traces']
    path=x.parents[2]/'review/S'/x.name/'custody-verification.json'
    with path.open('x') as out:json.dump(report,out,sort_keys=True,indent=2);out.write('\n')
