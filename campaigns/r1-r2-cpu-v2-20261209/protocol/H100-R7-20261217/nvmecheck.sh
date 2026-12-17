set -eu
export LC_ALL=C
python3 - <<'PY'
from pathlib import Path
import json,subprocess,re
def get(path):
 return path.read_text().strip() if path.is_file() else None
controllers=[dict(controller=p.name,model=get(p/'model'),transport=get(p/'transport'),state=get(p/'state')) for p in Path('/sys/class/nvme').glob('nvme[0-9]*')]
disks=[]
for p in Path('/sys/block').iterdir():
 if not re.fullmatch(r'(nvme[0-9]+n[0-9]+|sd[a-z]+|vd[a-z]+)',p.name):continue
 name=p.name
 disks.append(dict(name=name,model=get(p/'device/model'),bytes=int(get(p/'size'))*512,rotational=get(p/'queue/rotational'),driver='nvme' if name.startswith('nvme') else 'other',mounted=bool(subprocess.check_output(['lsblk','-nr','-o','MOUNTPOINT','/dev/'+name]).strip()),fs_types=sorted(set(subprocess.check_output(['lsblk','-nr','-o','FSTYPE','/dev/'+name]).decode().split()))))
pci=len([q for q in Path('/sys/bus/pci/devices').iterdir() if get(q/'class')=='0x010802'])
links=[]
for q in Path('/dev/disk/azure').rglob('*'):
 if q.is_symlink() and (q.name in ('resource','root') or '/local/' in str(q)) and re.fullmatch(r'[0-9]+|resource|root',q.name):
  links.append([str(q.relative_to('/dev/disk/azure')),q.resolve().name])
print(json.dumps(dict(controllers=controllers,disks=disks,pci_nvme=pci,azure_links=links),sort_keys=True))
PY
