# Direct file-rule comparator qualification

This pilot check reused the four dedicated campaign VMs. It requires `6.8.0-1064-azure` on both workers and `6.8.0-1074-azure` on the control plane, the same setup as the successful RuntimeGuard worker qualification. Tetragon uses the archived 1.8.0 chart manifest with NRI. Chart and rendered checksums were independently verified before the VMs started. [Image and manifest inputs](digests.json), [RuntimeGuard worker qualification](../archive-workers-20261209T1517Z/README.md).

The first attempt stopped during condition isolation. Kubernetes accepted deletion of the RuntimeGuard agent DaemonSet and its two Pods were still present when the script verified isolation. Tetragon was not installed in that attempt. The retry requests foreground deletion so that it waits for the dependent Pods before checking isolation. The test condition scopes the policy to the UUID-based fixture namespace and Pod label and monitors the shared 34-byte fixture. The command records require a successful positive read before assigning a denial outcome.

The second attempt found one terminating Pod from the previous DaemonSet generation after foreground deletion of the current controller. The next invocation explicitly waits for any remaining terminating Pod by name. Both early attempts restored the RuntimeGuard objects and verified deallocation. [First isolation stop](initial/session.json), [terminating Pod](retry/qualification/remaining-runtimeguard-agent.json), [second isolation stop](retry/session.json).

The third attempt verified that the two RuntimeGuard namespaces had no Pods and that the RuntimeGuard LSM programs were absent on both workers after reboot. The Tetragon chart reached the API. Kubernetes returned `NotFound` when asked to wait on the namespaced policy CRD before the Tetragon operator had created it. The script now waits for operator rollout, the appearance of the namespaced CRD, and its Established condition. [Isolated worker startup](crd-startup/qualification/qualification-nodes.json), [CRD result](crd-startup/qualification/tetragon-crd-ready.json), [deallocation](crd-startup/deallocation.jsonl).

With that readiness order, Tetragon 1.8.0 agents and runtime hooks started. The operator repeatedly failed because Kubernetes 1.30.14 rejected CEL rules that reference `self.return` in the CRDs. The run was interrupted after capture of the error to avoid keeping the four VMs allocated. No fixture reads ran under 1.8.0. [Recorded operator rejection](operator-ready/cel-rejection.json).

Tetragon 1.7.1 is the follow-up candidate before the pilot freeze. Its unmodified upstream schema has the namespaced LSM hook section and omits the failing `self.return` rules observed with 1.8.0. The comparison retains Kubernetes 1.30.14, containerd 2.2.1, the archived worker kernel, the NRI integration and the same 34-byte direct-read fixture. The 1.7.1 chart, rendering and schemas have independent hashes. [Version 1.7.1 release](https://github.com/cilium/tetragon/releases/tag/v1.7.1), [namespaced schema](https://github.com/cilium/tetragon/blob/v1.7.1/pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_tracingpoliciesnamespaced.yaml), [recorded inputs](version-1.7.1/digests.json).

## Result on Tetragon 1.7.1

The operator became ready and Kubernetes accepted the namespaced policy CRD. Both workers loaded `generic_lsm` in enforcement mode. NRI registered each fixture Pod with the expected UID and cgroup. RuntimeGuard had no Pods or loaded enforcement programs in the comparator snapshot. [Policy and command evidence](version-1.7.1/qualification/), [NRI registration](version-1.7.1/nri-fixture-registration.json).

| Worker | Bytes before the rule | Kernel result after the rule | Bytes after the rule in the independent read | Tetragon override counter |
|---|---:|---|---:|---:|
| A | 34 | `EPERM` | 0 | 2 |
| B | 34 | `EPERM` | 0 | 2 |

Two different read commands ran after the policy on each worker. The direct probe checked the kernel error and the separate command checked that no fixture bytes were returned. The per-policy override counters support attribution to Tetragon. This establishes equivalence with RuntimeGuard for the direct fixture read on the two workers. Exec, network, alternate paths, recreation and system cost still require their own protocol evidence. These runs contributed zero formal repetitions.

The workers advertised 110 allocatable Pod slots each. Occupancy and 100 actively generating workloads remain unverified. The first clock poll reported NTP synchronized on both workers and the control plane, and the second reported synchronization on all four hosts. Neither snapshot calibrates cross-host clock uncertainty. [Capacity](version-1.7.1/node-capacity.json), [initial clock poll](version-1.7.1/clock-preflight.json), [follow-up clock poll](version-1.7.1/clock-follow-up.json).

The fixture namespace and rendered Tetragon resources were deleted. A Pod inventory confirmed the comparator Pods were absent before the RuntimeGuard manifests were reapplied. The operator-created CRDs are outside the rendered resource list. The session and an independent Azure inventory confirmed all four VMs deallocated. [Session outcome](version-1.7.1/session.json), [deallocation journal](version-1.7.1/deallocation.jsonl), [independent VM inventory](version-1.7.1/final-power-state.json), [offline replay](version-1.7.1/independent-replay.json).

Replay the fixture, policy counters and NRI joins from the repository root.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
python3 "$camp/azure/verify_tetragon_records.py" \
  --record "$camp/azure/qualification-20261209/tetragon-file-20261209T1557Z/version-1.7.1" \
  --out /tmp/runtimeguard-tetragon-direct-file-replay.json
```
