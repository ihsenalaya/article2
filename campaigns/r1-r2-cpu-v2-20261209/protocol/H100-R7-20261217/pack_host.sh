set -euo pipefail
umask 077
cd /var/lib/runtimeguard-h0/cache01
test ! -e /var/lib/runtimeguard-h0/verified-01
test -s image-local.json
python3 -B - <<'PY'
import json
s=json.loads(open('offline.log').readlines()[-1])
assert s['complete'] and s['files']==12 and s['shards']==4 and s['bytes']==15242799511
PY
timeout -k 10s 550s python3 -B -I cache_bundle.py /var/lib/runtimeguard-h0/cache01/pilot /var/lib/runtimeguard-h0/qwen-a09a3545/model /var/lib/rancher/k3s/agent/containerd/io.containerd.content.v1.content/blobs/sha256 /var/lib/runtimeguard-h0/verified-01 >bundle.log
tail -1 bundle.log
cd /var/lib/runtimeguard-h0/verified-01
sha256sum H100-R5-20261217/verified-inputs/*
date -u
