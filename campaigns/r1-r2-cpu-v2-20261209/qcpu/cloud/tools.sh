#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -e "$1")
q=$(cd "$(dirname "$0")/.." && pwd)
bash "$q/build.sh" "$out"
cd "$out"
sha256sum --quiet -c "$q/local/binaries.sha256"
(cd operator && CGO_ENABLED=0 go build -mod=readonly -p=4 -trimpath -buildvcs=false -o ../images/lsm-probe ./cmd/lsm-probe)
echo '29f4db4af6196662847276e0b1109de6b52175c094354fdaaef823ea8e3e9ea8  images/lsm-probe' | sha256sum -c -
