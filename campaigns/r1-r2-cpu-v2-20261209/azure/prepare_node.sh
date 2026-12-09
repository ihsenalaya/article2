#!/usr/bin/env bash
# Execute on a named, dedicated Azure campaign VM.
set -euo pipefail

case "$(hostname -s)" in
  runtimeguard-control-plane|runtimeguard-worker-a|runtimeguard-worker-b|runtimeguard-pilot) ;;
  *) echo 'Unexpected host for campaign preparation' >&2; exit 2 ;;
esac

mode=${1:?Specify inspect, prepare-bpf, verify-bpf, prepare-archived-kernel or install-kubernetes}
kernel_config="/boot/config-$(uname -r)"
lsm_file=/sys/kernel/security/lsm
archived_kernel=6.8.0-1064-azure
kube_version=1.30.14-1.1

inspect() {
  uname -srmo
  lscpu --json
  awk '/^MemTotal:/ {print}' /proc/meminfo
  cat /etc/os-release
  stat -fc '%T' /sys/fs/cgroup
  cat /sys/fs/cgroup/cgroup.controllers
  grep -E '^CONFIG_(LSM|BPF_LSM|DEBUG_INFO_BTF)=' "$kernel_config"
  if [[ -r $lsm_file ]]; then cat "$lsm_file"; fi
  printf 'booted_kernel=%s\narchived_kernel=%s\n' "$(uname -r)" "$archived_kernel"
  apt-cache policy "linux-image-$archived_kernel"
  if command -v containerd >/dev/null; then containerd --version; fi
  if command -v kubelet >/dev/null; then kubelet --version; fi
}

prepare_bpf() {
  grep -qx 'CONFIG_BPF_LSM=y' "$kernel_config"
  test -r /sys/kernel/btf/vmlinux
  active=$(cat "$lsm_file")
  if [[ ,$active, == *,bpf,* ]]; then
    printf 'already_active %s\n' "$active"
    return
  fi
  if [[ ! $active =~ ^[a-zA-Z0-9_,]+$ ]] || grep -qE '(^|[[:space:]])lsm=' /proc/cmdline; then
    echo 'Active LSM list or existing explicit boot setting needs review' >&2
    return 2
  fi
  # On the Ubuntu cloud image later settings reset GRUB_CMDLINE_LINUX_DEFAULT.
  # Append BPF to the observed list and preserve the other active LSMs.
  install -d /etc/default/grub.d
  printf "GRUB_CMDLINE_LINUX=\"\${GRUB_CMDLINE_LINUX} lsm=%s,bpf\"\n" "$active" \
    > /etc/default/grub.d/99-runtimeguard-bpf-lsm.cfg
  update-grub
  printf 'reboot_required %s,bpf\n' "$active"
}

verify_bpf() {
  grep -qx 'CONFIG_BPF_LSM=y' "$kernel_config"
  test -r /sys/kernel/btf/vmlinux
  test "$(stat -fc '%T' /sys/fs/cgroup)" = cgroup2fs
  lsms=$(cat "$lsm_file")
  printf 'active_lsms=%s\n' "$lsms"
  [[ ,$lsms, == *,bpf,* ]]
}

prepare_archived_kernel() {
  if [[ $(uname -r) == "$archived_kernel" ]]; then
    printf 'already_booted %s\n' "$archived_kernel"
    return
  fi
  export DEBIAN_FRONTEND=noninteractive
  version=6.8.0-1064.72~22.04.1
  if ! dpkg-query -W -f='${Status} ${Version}\n' "linux-image-$archived_kernel" "linux-tools-$archived_kernel" 2>/dev/null \
      | grep -Fx "install ok installed $version" | awk 'END {exit (NR != 2)}'; then
    apt-get -o Acquire::Retries=3 update -qq
    apt-get install -y --no-install-recommends "linux-image-$archived_kernel=$version" "linux-tools-$archived_kernel=$version"
  fi
  test -r "/boot/initrd.img-$archived_kernel"
  grep -qx 'CONFIG_BPF_LSM=y' "/boot/config-$archived_kernel"
  update-grub
  # Select the signed archive kernel for one boot. Leave the image's fallback
  # unchanged while the older kernel is evaluated on the dedicated VMs.
  menu=$(sed -n "s/^submenu .*'\(gnulinux-advanced-[^']*\)'.*/\1/p" /boot/grub/grub.cfg)
  entry=$(sed -n "s/^[[:space:]]*menuentry .*'\(gnulinux-6\.8\.0-1064-azure-advanced-[^']*\)'.*/\1/p" /boot/grub/grub.cfg)
  if [[ ! $menu =~ ^gnulinux-advanced-[a-zA-Z0-9-]+$ || ! $entry =~ ^gnulinux-[a-zA-Z0-9.-]+$ ]]; then
    echo 'Precise GRUB archive entry could not be established' >&2
    return 2
  fi
  grub-reboot "$menu>$entry"
  grub-editenv /boot/grub/grubenv list | grep -Fx "next_entry=$menu>$entry"
  printf 'reboot_required %s\n' "$archived_kernel"
}

install_kubernetes() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o Acquire::Retries=3 update -qq
  apt-get install -y --no-install-recommends ca-certificates curl gpg runc conntrack
  if [[ $(hostname -s) == runtimeguard-worker-* ]]; then
    apt-get install -y --no-install-recommends linux-tools-common "linux-tools-$(uname -r)"
  fi
  modprobe overlay
  modprobe br_netfilter
  printf 'overlay\nbr_netfilter\n' > /etc/modules-load.d/runtimeguard-kubernetes.conf
  printf 'net.bridge.bridge-nf-call-iptables = 1\nnet.bridge.bridge-nf-call-ip6tables = 1\nnet.ipv4.ip_forward = 1\n' \
    > /etc/sysctl.d/99-runtimeguard-kubernetes.conf
  sysctl -p /etc/sysctl.d/99-runtimeguard-kubernetes.conf
  swapoff -a
  install -d -m 0755 /etc/apt/keyrings /etc/containerd
  repository=https://pkgs.k8s.io/core:/stable:/v1.30/deb
  work=$(mktemp -d)
  curl -fsSL --retry 3 "$repository/Release.key" -o "$work/kubernetes.asc"
  gpg --batch --yes --dearmor --output "$work/kubernetes.gpg" "$work/kubernetes.asc"
  install -m 0644 "$work/kubernetes.gpg" /etc/apt/keyrings/runtimeguard-kubernetes.gpg
  printf 'deb [signed-by=/etc/apt/keyrings/runtimeguard-kubernetes.gpg] %s/ /\n' "$repository" \
    > /etc/apt/sources.list.d/runtimeguard-kubernetes.list
  apt-get -o Acquire::Retries=3 update -qq
  apt-get install -y --no-install-recommends "kubeadm=$kube_version" "kubelet=$kube_version" "kubectl=$kube_version"
  apt-mark hold kubeadm kubelet kubectl

  archive=containerd-2.2.1-linux-amd64.tar.gz
  base=https://github.com/containerd/containerd/releases/download/v2.2.1
  curl -fsSL --retry 3 "$base/$archive" -o "$work/$archive"
  curl -fsSL --retry 3 https://raw.githubusercontent.com/containerd/containerd/v2.2.1/containerd.service \
    -o "$work/containerd.service"
  (cd "$work" && sha256sum --check <<'DIGESTS'
f5d8e90ecb6c1c7e33ecddf8cc268a93b9e5b54e0e850320d765511d76624f41  containerd-2.2.1-linux-amd64.tar.gz
1941362cbaa89dd591b99c32b050d82c583d3cd2e5fa63085d7017457ec5fca8  containerd.service
DIGESTS
  )
  tar -xzf "$work/$archive" -C /usr/local
  install -m 0644 "$work/containerd.service" /etc/systemd/system/containerd.service
  /usr/local/bin/containerd config default | sed 's/SystemdCgroup = false/SystemdCgroup = true/' \
    > /etc/containerd/config.toml
  grep -q 'SystemdCgroup = true' /etc/containerd/config.toml
  systemctl daemon-reload
  systemctl enable --now containerd kubelet
  systemctl restart containerd
  /usr/local/bin/containerd --version
  kubelet --version
  rm -- "$work/$archive" "$work/containerd.service" "$work/kubernetes.asc" "$work/kubernetes.gpg"
  rmdir -- "$work"
}

case "$mode" in
  inspect) inspect ;;
  prepare-bpf) prepare_bpf ;;
  verify-bpf) verify_bpf ;;
  prepare-archived-kernel) prepare_archived_kernel ;;
  install-kubernetes) install_kubernetes ;;
  *) echo 'Unknown preparation step' >&2; exit 2 ;;
esac
