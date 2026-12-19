#!/bin/bash
# Run from a full checkout containing the QCPU source commit on Linux/amd64.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
src=1da5ef67c206fa003764fdded601aa2b0839d746
out=$(realpath -e "$1")
test -z "$(ls -A "$out")"
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
test "$(go env GOVERSION)" = go1.27.5
export CGO_ENABLED=0 GOFLAGS='-buildvcs=false -mod=readonly -p=4 -trimpath'
git -C "$repo" -c core.autocrlf=false archive "$src" operator ebpf-agent | tar -xf - -C "$out"
cd "$out"
(cd ebpf-agent && go build -o ../original ./cmd/agent)
echo 'be1204c19ca7ce03740bab86750c39a8dfeb2ea69f907802bf4110e39121f432  original' | sha256sum -c -
git -c core.autocrlf=false apply --check "$here/workload-evidence.patch"
git -c core.autocrlf=false apply "$here/workload-evidence.patch"
(cd ebpf-agent && go test -count=1 ./cmd/agent ./internal/cgroupmap && go build -o ../agent ./cmd/agent)
echo 'ed09af6447ad8fc050af59b077575036e39b320d23f448044ab001060bf3d4d3  agent' | sha256sum -c -
python3 -B "$here/package.py" "$out"
python3 -B - "$here/../oci.json" <<'PY'
import sys,json
a,b=(json.load(open(name))["revision"] for name in (sys.argv[1],"oci.json"))
for key in ("architecture","config","binary_sha256","tag","digest"):
    if a[key]!=b[key]:
        raise ValueError("OCI mismatch for "+key)
PY
