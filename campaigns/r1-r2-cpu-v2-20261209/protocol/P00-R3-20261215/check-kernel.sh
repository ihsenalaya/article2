#!/usr/bin/env bash
# Boot a disposable, offline Linux guest without disk or host mounts.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${KERNEL:?provide the Azure kernel image}" "${BUSYBOX:?provide static busybox}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$here/../../../.." archive 1f905c62ad66328ea0391d5b8851f22f893b150f ebpf-agent operator | tar -x -C "$tmp"
cd "$tmp/ebpf-agent"
cp "$here/checks/capacity.go.txt" internal/loader/capacity_test.go
tree=$tmp/initramfs
mkdir -p "$tree"/{dev,proc,sys,tmp,bin}
cp "$BUSYBOX" "$tree/bin/busybox"
CGO_ENABLED=0 go test -mod=readonly -trimpath -c -o "$tree/loader.test" ./internal/loader
cat > "$tree/init" <<'INIT'
#!/bin/busybox sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t securityfs securityfs /sys/kernel/security
mount -t tracefs tracefs /sys/kernel/tracing
mount -t cgroup2 none /sys/fs/cgroup
ip link set lo up
uname -r
cat /sys/kernel/security/lsm
echo
export RUNTIME_GUARD_KERNEL_TESTS=1 RG_DISPOSABLE_GUEST=1
if [ "$(uname -r)" = "6.8.0-1064-azure" ] && /loader.test -test.v -test.timeout=210s; then
 echo 'KERNEL_CHECK_PASS'
else
 echo 'KERNEL_CHECK_FAIL'
fi
poweroff -f
INIT
chmod 755 "$tree/init"
(cd "$tree" && find . -print0 | cpio --null -o -H newc --quiet) > "$tmp/init.cpio"
opts=()
if [[ -n ${FIRMWARE:-} ]]; then opts+=(-L "$FIRMWARE" -bios "$BIOS"); fi
timeout 240 "${QEMU:-qemu-system-x86_64}" "${opts[@]}" -machine pc,accel=tcg -cpu max -m 1024 -smp 2 \
  -no-reboot -nodefaults -display none -serial stdio -monitor none -nic none \
  -kernel "$KERNEL" -initrd "$tmp/init.cpio" \
  -append 'console=ttyS0 quiet panic=-1 lsm=capability,bpf random.trust_cpu=on' | stdbuf -oL tr -d '\r' | tee "$tmp/boot"
grep -qx 'KERNEL_CHECK_PASS' "$tmp/boot"
grep -q -- '--- PASS: TestDenyOverrideLSM' "$tmp/boot"
grep -q -- '--- PASS: TestGuestAuditLoad' "$tmp/boot"
grep -q -- '--- PASS: TestDenyCapacity' "$tmp/boot"
