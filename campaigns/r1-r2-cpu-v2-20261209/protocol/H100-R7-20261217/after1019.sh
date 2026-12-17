set -eu
test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat /var/cache/rg-kernel1019/prev-boot)"
export LC_ALL=C
uname -r
efibootmgr |grep -E 'BootOrder|BootNext|BootCurrent'
mokutil --sb-state
test -c /dev/tpmrm0 && echo TPM-interface
test -f /sys/kernel/btf/vmlinux && echo BTF
stat -fc %T /sys/fs/cgroup
cat /sys/kernel/security/lsm;echo
cat /sys/kernel/security/lockdown;echo
modinfo -F version nvidia
modinfo -F signer nvidia
cat /sys/module/nvidia/version || true
nvidia-smi --query-gpu=name,driver_version --format=csv,noheader
nvidia-smi conf-compute -f;echo
nvidia-smi conf-compute -grs;echo
bpftool version || true
ls /dev/nvidia* |head -15
grep -E '^(CONFIG_BPF_LSM|CONFIG_LSM|CONFIG_SEV_GUEST)=' /boot/config-$(uname -r)
ls -l /dev/sev-guest || true
test "$(uname -r)" = '7.0.0-1019-azure-fde'
grep -Eq '(^|,)bpf(,|$)' /sys/kernel/security/lsm
mokutil --sb-state | grep -qx 'SecureBoot enabled'
test "$(cat /sys/module/nvidia/version)" = '595.91.07'
test "$(modinfo -F version nvidia)" = '595.91.07'
nvidia-smi conf-compute -f |grep -Eq 'CC status: +ON$'
nvidia-smi conf-compute -grs|grep -Eiq 'Ready state: +ready$'
echo BOOT-CHECK-PASS
