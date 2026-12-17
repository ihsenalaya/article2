set -eu
umask 077
export LC_ALL=C
test "$(uname -r)" = '7.0.0-1019-azure-fde'
grep -Eq '(^|,)bpf(,|$)' /sys/kernel/security/lsm
test -x /usr/bin/nvidia-container-runtime
test ! -e /etc/rancher/k3s
test ! -e /etc/systemd/system/k3s.service
test ! -e /usr/local/bin/k3s
test ! -e /var/lib/rancher/k3s
test -z "$(docker ps -q)"
test -z "$(ip -4 route |grep -E '^(10.42\.|10.43\.)' || :)"
systemctl is-active docker containerd
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp/binary"; rmdir -- "$tmp"' EXIT
curl -fsSL --proto '=https' --proto-redir '=https' --max-time 100 --retry 1 -o "$tmp/binary" 'https://github.com/k3s-io/k3s/releases/download/v1.37.4%2Bk3s1/k3s'
echo "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107  $tmp/binary"|sha256sum -c -
install -o root -g root -m 755 "$tmp/binary" /usr/local/bin/k3s
/usr/local/bin/k3s --version
install -d -o root -g root -m700 /etc/rancher/k3s
cat >/etc/rancher/k3s/config.yaml <<'YAML'
write-kubeconfig-mode: "0600"
secrets-encryption: true
disable:
  - traefik
  - servicelb
  - metrics-server
  - local-storage
YAML
cat >/etc/systemd/system/k3s.service <<'UNIT'
[Unit]
Description=K3s single node for RuntimeGuard H0
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=root
KillMode=process
Delegate=yes
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=150
Restart=on-failure
RestartSec=8
ExecStartPre=/sbin/modprobe overlay
ExecStartPre=/sbin/modprobe br_netfilter
ExecStart=/usr/local/bin/k3s server
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/k3s.service
systemctl daemon-reload
systemctl enable --now k3s
systemctl is-active k3s
k3s kubectl get --raw=/readyz
echo
k3s kubectl wait --for=condition=Ready node --all --timeout=90s
k3s kubectl get runtimeclass -o custom-columns=NAME:.metadata.name,HANDLER:.handler
k3s kubectl get pods -A --no-headers | awk '{print $1,$3,$4}'
f=/var/lib/rancher/k3s/agent/etc/containerd/config.toml
sha256sum "$f"
grep -E 'nvidia|[._]cni|bin_dir|conf_dir|^version' "$f"|head -18
test "$(stat -c %a /etc/rancher/k3s/k3s.yaml)" = 600
nvidia-smi conf-compute -f;echo
