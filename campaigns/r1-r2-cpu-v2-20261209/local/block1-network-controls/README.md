# Block 1 network observer validation on kind

One Pod on a dedicated kind node ran three positive controls. The sender and receiver ran in separate unprivileged containers sharing the Pod network namespace. The receiver logged the exact marker for each operation. All three messages reached the expected loopback endpoint. The receiver accepted 29 bytes over connected UDP/IPv4, 26 bytes over UDP/IPv4 using sendto, and 24 bytes over TCP/IPv6. Each transport was exercised once.

These observations qualify the local receiver and the positive path for these fixtures. Azure routing, signed policy behavior and comparative enforcement for the variants remain unmeasured. Formal repetitions completed for Block 1 remain zero. [Raw sender and receiver logs, Pod identity and results](run-6yp4e6eu/).

The initial kind image import failed on a missing multiarchitecture layer. Importing the locally available linux/amd64 image into the dedicated node succeeded. The Pod events record the initial image errors and both container starts. The run used one Kubernetes node and the kernel listed in versions.txt.

To reproduce, use a unique cluster name starting with rg-b1-, a private temporary directory and the two indicated local images. Execute from this directory. The run directory must be new.

```sh
set -eu
work=$(mktemp -d)
name="rg-b1-$(date -u +%Y%m%d%H%M%S)-$$"
kind create cluster --name "$name" --image kindest/node:v1.35.0 --kubeconfig "$work/config" --wait 120s
trap 'kind delete cluster --name "$name" --kubeconfig "$work/config"' EXIT
docker image save --platform linux/amd64 -o "$work/python.tar" python:3.10-alpine
docker exec -i "$name-control-plane" ctr -n k8s.io images import --platform linux/amd64 - < "$work/python.tar"
python3 run.py --kubeconfig "$work/config" --record "$work/record"
```
