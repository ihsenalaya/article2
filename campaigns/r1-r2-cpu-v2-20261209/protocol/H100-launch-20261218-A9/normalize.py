"""Summarize controlled CPU probe events. Record no identifiers or environment dumps."""
import sys,json,re,hashlib
from pathlib import Path
TRIALS=['original','gemm','readline','inproc','combined']
TERMS=['openat(AT_FDCWD, "/etc/inputrc"', 'execve("/usr/local/cuda/bin/nvcc", ["/usr/local/cuda/bin/nvcc", "--version"]','execve("/usr/sbin/ip", ["/usr/sbin/ip", "link"]']
def summarize(root):
    out=[]
    for name in TRIALS:
        q=json.loads((root/(name+'.results')).read_bytes())
        text=(root/(name+'.trace')).read_text()
        counts=[text.count(t) for t in TERMS]
        assert q['python']=='3.12.3' and q['simulated_gpu'] and not q['native_uuid']
        assert q['client']==('InprocClient' if name in ('inproc','combined') else 'SyncMPClient')
        assert q['deep_gemm']==(name not in ('gemm','combined'))
        assert counts==[int(name not in ('readline','combined')),int(name not in ('gemm','combined')),int(name not in ('inproc','combined'))]
        assert sum(1 for line in text.splitlines() if 'execve(' in line and ('/ip"' in line or '/nvcc"' in line))==sum(counts[1:])
        out.append(dict(q,case=name,inputrc=counts[0],nvcc_version=counts[1],ip_link=counts[2]))
    hashes=[json.loads((root/'layers'/(str(i)+'.json')).read_bytes())['sha'] for i in range(40)]
    return dict(simulated_gpu=True,real_inference=False,layer_digests=hashes,observations=out)
if __name__=='__main__':print(json.dumps(summarize(Path(sys.argv[1])),indent=2,sort_keys=True))
