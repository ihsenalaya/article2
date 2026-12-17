#!/usr/bin/env bash
# Linux amd64. No kubeconfig or container runtime used in this step.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
out=$(realpath -m "${1:?pass a fresh directory outside the checkout}")
case "$out/" in "$root/"*) echo 'choose an output directory outside the checkout' >&2; exit 2;; esac
mkdir "$out"
mkdir "$out/build" "$out/src"
cp -r "$root/ebpf-agent" "$root/operator" "$out/src/"
relative=campaigns/r1-r2-cpu-v2-20261209/protocol/HCPU-Trust-20261217
mkdir -p "$out/src/$relative"
cp -r "$here/platform" "$out/src/$relative/"
cd "$out/src"
export KUBECONFIG=/dev/null
export GOFLAGS="-buildvcs=false -p=4 -mod=readonly"
export GOMAXPROCS=4
if [[ -z "${KUBEBUILDER_ASSETS:-}" ]];then
 curl --retry 2 -fsSL "https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v1.29.0/envtest-v1.29.0-linux-amd64.tar.gz" -o "$out/env.tar.gz"
 echo '256020ab84ee6d8d55bd7a25f6abbfeefebade0d8d17cd7c3d1c3b08a9b4859454e97f4972dae8ba31388a4c70c5cc0828c4ff91308d76d65286a592586fbf96'"  $out/env.tar.gz" | sha512sum -c
 tar -xzf "$out/env.tar.gz" --no-same-owner -C "$out"
 export KUBEBUILDER_ASSETS="$out/controller-tools/envtest"
fi
for bin in kube-apiserver kubectl etcd;do test -x "$KUBEBUILDER_ASSETS/$bin";done
go version
"$KUBEBUILDER_ASSETS/kube-apiserver" --version
run_suite(){
 local label=$1 dir=$2
 shift 2
 (cd "$dir";go mod verify;go test -json -count=1 "$@" > "$out/$label.jsonl")
}
run_suite agent ebpf-agent ./...
run_suite operator operator ./pkg/... ./cmd/... ./api/... ./internal/...
run_suite platform "$relative/platform" ./...
python3 "$here/summary.py" "$out" > "$out/results.tsv"
export CGO_ENABLED=0
(cd ebpf-agent;go test -trimpath -c -o "$out/build/exercise" ./cmd/agent;go build -trimpath -o "$out/agent" ./cmd/agent)
(cd operator;go build -trimpath -o "$out/build/verify-evidence" ./cmd/verify-evidence)
(cd "$relative/platform";go build -trimpath -o "$out/check-bundle" ./cmd/check-bundle)
cp "$here"/{run.sh,Dockerfile} "$out/build/"
(cd "$out";sha256sum agent check-bundle build/* > binaries.sha256)
cat "$out/binaries.sha256"
