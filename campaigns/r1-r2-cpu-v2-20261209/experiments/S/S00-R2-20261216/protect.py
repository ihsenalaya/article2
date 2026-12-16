"""Keep sensitive diagnostic fields in private custody. Hash originals first."""
import json,os,hashlib,re
from pathlib import Path
def filter_trace(d):
    p=d/'trace-end.json'
    if not p.exists() or (d/'custody.json').exists():return
    raw=p.read_bytes()
    h=hashlib.sha256(raw).hexdigest()
    archive=Path(os.environ['R'])/'vault'/h
    if not archive.exists():
        with archive.open('xb') as f:f.write(raw)
    assert archive.read_bytes()==raw
    data=json.loads(raw)
    selected=[]
    for line in data['trace']:
        if 'sys_connect(' in line:
            if 'probe-' not in line:continue
            line=re.sub('uservaddr: [a-fA-F0-9]+','uservaddr: withheld',line)
        selected.append(line)
    count=len(data['trace'])-len(selected)
    data['trace']=selected
    info=dict(file=p.name,original_sha256=h,unrelated_calls_removed=count,withheld='user memory addresses')
    if (d/'SHA256SUMS').exists():
        old=(d/'SHA256SUMS').read_bytes()
        (d/'original.sha256').write_bytes(old)
        info['original_manifest_sha256']=hashlib.sha256(old).hexdigest()
    p.write_text(json.dumps(data,indent=2)+'\n')
    (d/'custody.json').write_text(json.dumps(info,indent=2)+'\n')
    (d/'SHA256SUMS').write_text(''.join(hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.name+'\n' for f in sorted(d.iterdir()) if f.name!='SHA256SUMS'))
