#!/bin/bash
# Linux amd64. Use absolute locations for the output and optional tool root.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/observer/bpf" "$out/generator"
cp "$src"/observer/{go.mod,go.sum,*.go} "$out/observer/"
cp "$src"/observer/bpf/* "$out/observer/bpf/"
cp "$src"/generator/{go.mod,*.go} "$out/generator/"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTOOLCHAIN=local
unset GOFLAGS
cd "$out/observer"
tool=${TOOL_ROOT:-}
if [ -n "$tool" ];then
 export LD_LIBRARY_PATH="$tool/usr/lib/x86_64-linux-gnu"
 export PATH="$tool/usr/bin:$PATH"
fi
clang-15 --version
go version
for prog in agent diagnostic;do
 clang-15 -O2 -target bpfel -g -D__TARGET_ARCH_x86 -I"$tool/usr/include" -I/usr/include/x86_64-linux-gnu -fdebug-compilation-dir=/f1 -c bpf/"$prog".bpf.c -o "$prog".o
done
go build -mod=readonly -trimpath -buildvcs=false -o "$out/observer-bin" .
go vet -mod=readonly ./...
cd "$out/generator"
go test -count=1 -mod=readonly ./...
go vet ./...
go build -mod=readonly -trimpath -buildvcs=false -o "$out/generator-bin" .
cd "$out"
sha256sum observer/{agent,diagnostic}.o observer-bin generator-bin
