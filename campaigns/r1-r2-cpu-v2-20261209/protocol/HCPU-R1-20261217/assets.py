"""Download pinned public inputs to a private cache. Weights require explicit opt-in."""
import argparse, csv, hashlib, io, json, os, shutil, subprocess, tarfile, zipfile
from pathlib import Path
from collections import Counter
import urllib.request
ROOT=Path(__file__).resolve().parent
def sha(data): return hashlib.sha256(data).hexdigest()
def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''): h.update(chunk)
    return h.hexdigest()
def fetch(p,url,h):
    if not p.exists():
        part=p.with_suffix(p.suffix+'.part')
        subprocess.run(['curl.exe' if os.name=='nt' else 'curl','-fsSL','--retry','2','--max-time','3600',url,'-o',str(part)],check=True)
        if digest(part)!=h: raise ValueError(p.name)
        part.rename(p)
    if digest(p)!=h: raise ValueError(p.name)
def download(cache,weights=False):
    lock=json.loads((ROOT/'inputs.json').read_text())
    for item in lock['downloads']:
        d=cache/item['path']
        d.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        fetch(d,item['url'],item['sha256'])
    m=lock['model']
    need=sum(i['size'] for i in m['files'] if not (cache/'model'/i['name']).exists())
    if weights and shutil.disk_usage(cache).free<need+10*1024**3:
        raise IOError('The cache needs space for the verified shards and 10 GiB of host headroom')
    for f in m['files']:
        if not weights and f['name'].endswith('.safetensors'):continue
        d=cache/'model'/f['name']
        d.parent.mkdir(exist_ok=True)
        url='https://huggingface.co/'+m['name']+'/resolve/'+m['revision']+'/'+f['name']
        if 'sha256' not in f:
            if not d.exists():subprocess.run(['curl.exe' if os.name=='nt' else 'curl','-fsSL','--retry','2',url,'-o',str(d)],check=True)
            data=d.read_bytes()
            if hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()!=f['git_blob']:raise ValueError(d.name)
        else:fetch(d,url,f['sha256'])
        if d.stat().st_size!=f['size']: raise ValueError(d.name)
    print('Verified local inputs. Model weights included:', weights)
def corpus(cache):
    path=cache/'source.csv'
    if digest(path)!=json.loads((ROOT/'inputs.json').read_text())['corpus_sha256']:raise ValueError('dataset drift')
    with path.open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    seen=set()
    out=[]
    for r in sorted(rows,key=lambda a:sha(('rg-hcpu-v1/'+a['Complaint ID']).encode())):
        txt=r['Consumer complaint narrative'].strip()
        if not (r['Consumer consent provided?']=='Consent provided' and 150<=len(txt)<=3000):continue
        k=sha(txt.encode())
        if k in seen:continue
        seen.add(k)
        out.append(dict(id=sha(('CFPB/'+r['Complaint ID']).encode()),text=txt,target=r['Product'],source_id=r['Complaint ID']))
    groups=sorted(set(r['target'] for r in out))
    assert len(groups)==3

    groups={g:iter([r for r in out if r['target']==g]) for g in groups}
    selected=[next(groups[sorted(groups)[i%3]]) for i in range(100)]
    assert len(set(r['id'] for r in selected))==100
    return selected
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('cache',type=Path)
    p.add_argument('--weights',action='store_true')
    a=p.parse_args()
    download(a.cache,a.weights)
    print(Counter(r['target'] for r in corpus(a.cache)))
