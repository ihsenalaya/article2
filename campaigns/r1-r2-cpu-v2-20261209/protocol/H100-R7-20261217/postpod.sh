set -eu
date -u
python3 - <<'PY'
import json,subprocess
def get(*a):
 return json.loads(subprocess.check_output(['k3s',*a,'-o','json']))
pods=get('kubectl','get','pods','-A')['items']
pids=[p["metadata"]["uid"] for p in pods]
others=[p for p in pods if p['metadata']['namespace']!='kube-system']
ctr=get('crictl','ps')['containers']
print("non_system_pods",len(others))
print("cuda_running",sum(c['metadata']['name']=='cuda' for c in ctr))
r=json.load(open("/var/lib/kubelet/device-plugins/kubelet_internal_checkpoint"))['Data']
entries=[e for e in r['PodDeviceEntries'] or [] if e['ResourceName']=='nvidia.com/gpu']
print('gpu_checkpoint_entries',len(entries))
print('gpu_checkpoint_no_active_pod',sum(e["PodUID"] not in pids for e in entries))
print('active_gpu_request_count',sum(int(c.get('resources',{}).get('limits',{}).get('nvidia.com/gpu',0)) for p in pods for c in p['spec']['containers']))
print('gpu_process_count',len(subprocess.check_output(['nvidia-smi','--query-compute-apps=pid','--format=csv,noheader']).splitlines()))
assert not others
PY
test ! -e /dev/nvme0
date -u
