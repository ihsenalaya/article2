# Kind validation of the two direct permission roles

This workstation check runs the first phase of the amended experiment. Each role has its own Pod. The fixture shell and the two role mappings come from the Azure mixed-role driver. Both target programs, both fixture files, and both TCP ports are accessible during this phase. Each role receives the original input binary. The two TCP receivers run in a third Pod on the private kind network. The script starts the probes on the same node clock and checks overlap. The signed-policy and tool-specific enforcement phases require the Azure workers.

To reproduce, start in this directory with the two recorded local images and the rebuilt pilot probe in operator/bin. The run directory and cluster name must be new.

```sh
set -eu
work=$(mktemp -d)
name="rg-direct-$(date -u +%Y%m%d%H%M%S)-$$"
mkdir "$name"
kind create cluster --name "$name" --image kindest/node:v1.35.0 --kubeconfig "$work/config" --wait 120s >"$name/setup.log" 2>&1
trap 'kind delete cluster --name "$name" --kubeconfig "$work/config"' EXIT
docker image save --platform linux/amd64 -o "$work/image.tar" python:3.10-alpine
docker exec -i "$name-control-plane" ctr -n k8s.io images import --platform linux/amd64 - < "$work/image.tar" >>"$name/setup.log" 2>&1
python3 -B run.py --kubeconfig "$work/config" --out "$name" >"$name/driver.log" 2>&1
```

See the [raw run](rg-direct-udlhoh0p/). Each role's attempt array retains the two expected-condition labels used by the protected phase. Both labels denote accessible targets in this positive control. The role effect records preserve marker contents, file bytes and read return status. Each listener journal contains the connection and per-attempt marker from both role Pods. The independent repetition count contributed to the amended Azure series is zero.

The run completed all 12 direct attempts. All four expected TCP markers arrived once. Both sets of exec markers and file readbacks matched, including the permitted program that returns exit code 1. The first-to-last probe intervals of the two roles overlapped by 2.007450163 seconds. The dedicated cluster was deleted after collection. [Summary](rg-direct-udlhoh0p/summary.json) · [Cleanup log](rg-direct-udlhoh0p/cleanup.log)
