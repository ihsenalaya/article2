#!/bin/bash
set -euo pipefail
umask 077
cd /var/lib/runtimeguard-h0/act5
test -z "$(k3s kubectl -n rg-h0 get pods -o name)"
sha256sum --quiet -c assets.sha256
img=docker.io/vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484
k3s crictl inspecti "$img" >image-local.json
python3 -IB verify_cache.py >verified-image
python3 -B cache5.py >verified-model
mokutil --sb-state |grep -q 'SecureBoot enabled'
test -f /sys/kernel/btf/vmlinux
test -f /sys/fs/cgroup/cgroup.controllers
nvidia-smi conf-compute -f |grep -Eq 'CC status: +ON$'
nvidia-smi conf-compute -grs|grep -Eiq 'Ready state: +ready$'
test -z "$(nvidia-smi --query-compute-apps=pid --format=csv,noheader)"
test -c /dev/tpmrm0
mkdir -p view
ctr(){ k3s ctr --namespace k8s.io "$@"; }
ctr images mount "$img" "$PWD/view" >mount-log
trap 'ctr images unmount "$PWD/view" >>mount-log' EXIT
python3 -B - <<'PY'
import os,json,sys
from pathlib import Path
import h0profile as profile
root=Path('view').resolve()
cmd='/usr/bin/python3.12'
assert (root/cmd[1:]).is_file() and (root/cmd[1:]).resolve().is_relative_to(root)
tools=[t for t in profile.TOOLS if (root/t[1:]).exists() and (root/t[1:]).resolve().is_relative_to(root)]
devices=[p for p in profile.GPU if Path(p).is_char_device()]
profile.signed(cmd,devices,tools)
output=dict(python=cmd,hz=os.sysconf('SC_CLK_TCK'),tools=tools,devices=devices,cc=True,secure_boot=True,v2=True,
 model_checked=Path('verified-model').read_text().startswith('verified'),image=json.loads(Path('verified-image').read_bytes()))
print(json.dumps(output))
PY
