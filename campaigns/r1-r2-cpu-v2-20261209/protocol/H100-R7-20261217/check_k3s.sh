set -eu
test "$(uname -r)" = '7.0.0-1019-azure-fde'
test "$(k3s kubectl get runtimeclass nvidia -o jsonpath='{.handler}')" = nvidia
k3s kubectl -n kube-system rollout status ds/nvidia-device-plugin --timeout=45s
k3s kubectl -n kube-system wait --for=condition=available deployment/coredns --timeout=30s
k3s kubectl wait --for=condition=Ready node --all --timeout=30s
k3s kubectl wait --for='jsonpath={.status.allocatable.nvidia\.com/gpu}=1' node --all --timeout=45s
k3s kubectl get nodes -o json | python3 -c 'import json,sys;r,=json.load(sys.stdin)["items"]; n=r["status"];c=n["capacity"]["nvidia.com/gpu"];a=n["allocatable"]["nvidia.com/gpu"];print(json.dumps(dict(gpu_capacity=c,gpu_allocatable=a,kernel=n["nodeInfo"]["kernelVersion"])));assert a==c=="1"'
k3s kubectl -n kube-system get pod -l app.kubernetes.io/name=nvidia-device-plugin -o json | python3 -c 'import json,sys;r,=json.load(sys.stdin)["items"]; s,=r["status"]["containerStatuses"];print(s["imageID"],s["ready"],s["restartCount"]);assert s["imageID"]=="nvcr.io/nvidia/k8s-device-plugin@sha256:c62cc3a8b7c35422067b0f8f7e9b04c935245d86edf1e16257951bee79f5a5ca" and s["ready"] and not s["restartCount"]'
k3s kubectl get --raw=/readyz;echo
systemctl is-active k3s docker containerd
nvidia-smi conf-compute -f;echo
nvidia-smi conf-compute -grs;echo
sha256sum /var/lib/rancher/k3s/agent/etc/containerd/config.toml
if bpftool link show|grep -E 'lsm_file_open';then exit 1;fi
date -u
