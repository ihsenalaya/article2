set -euo pipefail
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
unset RUNTIME_GUARD_KERNEL_TESTS RG_DISPOSABLE_GUEST
out=$(realpath -e "$1")
cd "$out/baseline/ebpf-agent"
go test -count=1 ./cmd/agent ./internal/cgroupmap ./internal/policy ./internal/trustverify
go test -count=1 -v -run '^(TestS2DeferredOnly|TestS063.*)$' ./cmd/agent
go build -o "$out/agent" ./cmd/agent
cd "$out"
sha256sum agent
mkdir ctx
install -m755 agent ctx/agent
printf 'FROM scratch\nCOPY agent /agent\nUSER 0\nENTRYPOINT ["/agent"]\n' >ctx/Dockerfile
tag=ghcr.io/ihsenalaya/runtimeguard-qcpu-agent:s-leaf-retry-$(sha256sum agent|cut -c1-16)
docker build --quiet --network none --platform linux/amd64 --provenance=false -t "$tag" ctx
docker image inspect "$tag" --format "{{.Id}} baseline-agent $tag" > image.txt
