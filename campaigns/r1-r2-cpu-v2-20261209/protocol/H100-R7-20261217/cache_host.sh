set -euo pipefail
umask 077
export LC_ALL=C
test "$(uname -r)" = '7.0.0-1019-azure-fde'
grep -Eq '(^|,)bpf(,|$)' /sys/kernel/security/lsm
mokutil --sb-state | grep -qx 'SecureBoot enabled'
nvidia-smi conf-compute -f |grep -Eq 'CC status: +ON$'
nvidia-smi conf-compute -grs|grep -Eiq 'Ready state: +ready$'
test -z "$(nvidia-smi --query-compute-apps=pid --format=csv,noheader)"
k3s kubectl wait --for=condition=Ready node --all --timeout=45s
k3s kubectl get pods -A -o json | python3 -c 'import json,sys;assert all(r["metadata"]["namespace"]=="kube-system" for r in json.load(sys.stdin)["items"])'
base=/var/lib/runtimeguard-h0
test "$(stat -c %d /var/lib)" = "$(stat -c %d /)"
test "$(stat -c %d /var/lib/rancher/k3s/agent/containerd)" = "$(stat -c %d /)"
test ! -L "$base"
if test ! -e "$base"; then mkdir -m700 "$base";fi
test "$(stat -c %u:%a "$base")" = 0:700
test "$(df -Pm "$base" |tail -1|awk '{print $4}')" -gt 78000
test "$(date +%s)" -lt "$end"
mkdir -m700 "$base/$attempt"
cd "$base/$attempt"
# PINNED_TOOLS
printf '%s\n' "prepared"
timeout --kill-after=10s "$((end-$(date +%s)))s" python3 -I -B stage.py --root "$base/qwen-a09a3545" --fetch --deadline-utc "$end" >model.log 2>model.err &
models=$!
img=docker.io/vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484
timeout --kill-after=10s "$((end-$(date +%s)))s" k3s crictl pull "$img" >pull.log 2>pull.err &
pull=$!
m=0
i=0
wait "$models" || m=$?
wait "$pull" || i=$?
echo "model_exit=$m image_exit=$i"
if test "$i" = 0; then
 k3s crictl inspecti "$img" >image-local.json
 python3 -I -B verify_cache.py
fi
if test "$m" = 0;then
 python3 -I -B stage.py --root "$base/qwen-a09a3545" --deadline-utc "$end" >offline.log
 tail -1 offline.log
fi
test "$m" = 0 && test "$i" = 0
