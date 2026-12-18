#!/bin/bash
set -euo pipefail
umask 077
cd /var/lib/runtimeguard-h0/act5
K=/var/lib/rancher/k3s/agent/etc/containerd
H=/opt/runtimeguard/h100
pin="$K/config-v3.toml.tmpl"
k(){ k3s kubectl --request-timeout=8s "$@"; }
health(){
 for i in {1..48};do
  if k get --raw=/readyz >api.out 2>/dev/null && grep -qx ok api.out && k -n kube-system rollout status deployment/coredns --timeout=6s >dns.out 2>&1 && getent ahostsv4 management.azure.com >/dev/null;then return 0;fi
  sleep 2
 done
 return 1
}
case "$1" in
 prepare)
  test ! -f "$pin"
  test ! -L "$pin"
  test ! -e "$H/host.json"
  test -z "$(k -n rg-h0 get pods -o name)"
  test -z "$(nvidia-smi --query-compute-apps=pid --format=csv,noheader)"
  sha256sum --quiet -c assets.sha256
  for f in startup.py runtime.py plugin_gate.py dispatch.py live_bridge.py relay.py;do cmp "$H/$f" "$f";done
  for f in handler.py entry_state.py;do
   if [[ -e "$H/$f" ]];then cmp "$f" "$H/$f";else install -m755 "$f" "$H/$f";fi
  done
  health
  python3 -IB hostcheck.py prepare "$2" >precheck
  test ! -e switched
  systemd-run --quiet --unit=rg-a5-restore --on-calendar="@$(($2+5))" --timer-property=AccuracySec=1s /bin/bash "$PWD/session.sh" restore
  install -m600 pending "$pin"
  touch switched
  systemctl restart k3s
  health
  cd /var/lib/runtimeguard-h0/act5
  k3s ctr version >ctr-version
  /var/lib/rancher/k3s/data/current/bin/containerd --config "$K/config.toml" config dump >effective
  python3 -IB hostcheck.py active "$2"
  ;;
 restore)
  if [[ -f switched && ! -f restored ]];then
    if [[ -e "$pin" ]];then cmp "$pin" pending; mv "$pin" "$PWD/applied-template";fi
    systemctl restart k3s
    health
    cmp "$K/config.toml" k3s-toml
    touch restored
  fi
  ;;
 *) exit 2 ;;
esac
