#!/usr/bin/env bash
# Unprivileged emulation. No host devices, volumes, images, shared folders or network interfaces.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
prefix=$(realpath -e "$1")
out=$(realpath -e "$2")
cd "$out"
test -x guest/lock
test ! -e serial.log
test "$(id -u)" != 0
kernel="$prefix/boot/vmlinuz-6.8.0-1064-azure"
echo "ebb569805ab12818a57c79a578df576faca23b749dc379538087af430519986a  $kernel" | sha256sum --quiet -c -
mkdir guest/{bin,dev,etc,proc,sys,tmp,run}
install -m 755 "$prefix/bin/busybox" guest/bin/busybox
install -m 755 "$here/init" guest/init
(cd guest && find . -print0 | LC_ALL=C sort -z | cpio --null -o --owner=0:0 -H newc --quiet) >initrd
export LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu:$prefix/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$prefix/usr/lib/x86_64-linux-gnu/qemu"
ulimit -c 0
timeout 200 "$prefix/usr/bin/qemu-system-x86_64" -machine pc,accel=tcg -cpu max -m 1536 -smp 2 \
  -L "$prefix/usr/share/qemu" -bios "$prefix/usr/share/seabios/bios-256k.bin" \
  -nodefaults -no-user-config -display none -monitor none -nic none -serial stdio -no-reboot \
  -smbios "type=1,product=QCPU disposable" -kernel "$kernel" -initrd initrd \
  -append 'console=ttyS0 quiet panic=1 qcpu.disposable=1 lsm=lockdown,capability,landlock,yama,apparmor,bpf' \
  >serial.log 2>&1
tr -d '\r' < serial.log | sed -n 's/^QCPU //p' >events.jsonl
grep -q '"phase":"complete"' events.jsonl
