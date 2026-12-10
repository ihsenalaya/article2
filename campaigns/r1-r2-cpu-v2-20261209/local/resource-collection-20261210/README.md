# Local validation of aligned resource collection

The dedicated kind cluster contained one control plane and two workers on Kubernetes v1.35.0. The WSL host played the pilot role. The runner verified all three Ready nodes, the common Linux boot and the zero monotonic and boottime offsets in the four execution contexts. These contexts share a guest kernel, so their guest CPU counters describe overlapping scope. The collector retained separate Kubernetes component cgroups and the WSL sampler tracking scope. [Kind manifest](cluster.yaml), [clock plan and component identities](clock-plan.json).

All four journals captured ten samples over an eight-second requested window. The greatest sampling-start delay was 1.958 ms on WSL. The capture exit codes were zero. Replay recovered the CPU and memory journals for kubelet and containerd on each kind node and kube-apiserver and etcd on the control plane. The WSL root cgroup did not expose the cgroup usage gauge `memory.current`. Its guest memory counters remained available. A replay with a worker journal assigned to the other worker raised an identity error before it emitted a summary. [Raw journals](journals/), [replay](summary.json).

This validation exercises scheduling, collection and replay. Whole-system Azure cost still needs the actual four-guest paced windows, the active protection components, the listener, and the verifier. Direct private-network clock bounds are required for the distinct Azure monotonic clocks. This local run contributes zero formal repetitions.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/local/resource-collection-20261210"
work=$(mktemp -d)
kind create cluster --name runtimeguard-telemetry-20261210 \
  --config "$record/cluster.yaml" --image kindest/node:v1.35.0 \
  --kubeconfig "$work/kubeconfig" --wait 120s
python3 "$camp/scripts/validate_kind_node_resources.py" --cluster runtimeguard-telemetry-20261210 \
  --kubeconfig "$work/kubeconfig" --out "$work/capture"
python3 "$camp/scripts/replay_node_resources.py" --clock-plan "$record/clock-plan.json" \
  --journals "$record/journals" --out "$work/replay.json"
cmp "$record/summary.json" "$work/replay.json"
kind delete cluster --name runtimeguard-telemetry-20261210 --kubeconfig "$work/kubeconfig"
```

The published copy labels the WSL hostname `local-wsl-pilot` in the clock plan and the corresponding journal. The raw sample values and timing fields are preserved.

The dedicated kind cluster and its downloaded node image were removed after verification. An independent Azure inventory returned all four campaign VMs as deallocated. [Azure power state](azure-state.json).
