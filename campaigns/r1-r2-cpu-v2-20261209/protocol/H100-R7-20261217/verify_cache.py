"""Verify the stored K3s image descriptors from disk without starting a container."""
import hashlib,json
from pathlib import Path
def require(ok):
 if not ok: raise ValueError("unverified local OCI content")
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
base=Path('/var/lib/rancher/k3s/agent/containerd/io.containerd.content.v1.content/blobs/sha256')
pin='cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484'
image='docker.io/vllm/vllm-openai@sha256:'+pin
status=json.loads(Path('image-local.json').read_bytes())['status']
require(image in status['repoDigests'])
require(sha(base/pin)==pin)
m=json.loads((base/pin).read_bytes())
require(len(m['layers'])==40 and sum(x['size'] for x in m['layers'])==10036518499)
require(m['config']['digest']==status['id'])
for item in [m['config']]+m['layers']:
 digest=item['digest'].removeprefix('sha256:')
 p=base/digest
 require(p.stat().st_size==item['size'] and sha(p)==digest)
print(json.dumps(dict(manifest=pin,config=status['id'],layers=40,compressed_bytes=10036518499,verified=True)))
