#!/bin/bash
set -eu
: "${HEADERS:?directory containing vmlinux.h}" "${LIBBPF:?libbpf include directory}" "${DEST:?empty output path}"
src=$(realpath "$(dirname "$0")/../../../../ebpf-agent/bpf")
test ! -e "$DEST"
mkdir -p "$DEST/headers"
cp "$src/common.h" "$DEST/"
cp "$HEADERS/vmlinux.h" "$DEST/headers/"
cd "$DEST"
# Read the hook's four arguments before the chained LSM return value.
old='lsm_bpf_lock, int cmd, union bpf_attr *attr, unsigned int size, int ret)'
test "$(grep -Fc "$old" "$src/agent.bpf.c")" = 1
sed 's/lsm_bpf_lock, int cmd, union bpf_attr \*attr, unsigned int size, int ret)/lsm_bpf_lock, int cmd, union bpf_attr *attr, unsigned int size, bool kernel, int ret)/' "$src/agent.bpf.c" >agent.bpf.c
clang -target bpfel -mcpu=v1 -I"$LIBBPF" -I. -Iheaders -D__TARGET_ARCH_x86 -O2 -g -fdebug-prefix-map="$PWD"=. -c agent.bpf.c -o agent_x86_bpfel.o
llvm-strip -g agent_x86_bpfel.o
llvm-objdump -d --section=lsm/bpf agent_x86_bpfel.o >bpf-lock.asm
head -7 bpf-lock.asm
sha256sum headers/vmlinux.h agent.bpf.c agent_x86_bpfel.o
