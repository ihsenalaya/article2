import tempfile,subprocess,json,tarfile,hashlib
from pathlib import Path
tmp=tempfile.TemporaryDirectory()
w=Path(tmp.name)
n=Path(__file__).resolve().parent
x=n.parents[1]/'experiments/S/S00-R1-20261216-Q2'
f=n.parent/'S00-R1-20261216'
binaries={name:h for h,name in (r.split() for r in (f/'checks/binaries.sha256').read_text().splitlines())}
pins=(f/'checks/local-images.txt').read_text().splitlines()+[(x/'followup/image.txt').read_text()]
for i,line in enumerate(pins):
    pin,name,tag=line.split()
    binary=name.split('-',1)[1]
    expected=binaries[name] if i<7 else next(l.split()[0] for l in (x/'followup/build.log').read_text().splitlines() if l.endswith('  agent'))
    dest=w/('docker-%s.tar'%i)
    subprocess.run(['docker','image','save',tag,'-o',dest],check=True)
    with tarfile.open(dest) as t:
        m,=json.load(t.extractfile('manifest.json'))
        layer,=m['Layers']
        with tarfile.open(fileobj=t.extractfile(layer)) as data:
            files=[p for p in data if p.isfile()]
            target,=files
            assert target.name.lstrip('./')==binary
            assert hashlib.sha256(data.extractfile(target).read()).hexdigest()==expected
    print(name,expected,flush=True)
