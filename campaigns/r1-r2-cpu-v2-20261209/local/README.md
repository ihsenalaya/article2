# Local validation

The validation used a dedicated kind cluster, `runtimeguard-r1r2-20261209`. Both nodes ran Kubernetes v1.35.0, containerd 2.2.0, cgroup v2 and Linux 6.6.87.2-microsoft-standard-WSL2. Reading securityfs in the nodes showed `capability,landlock,yama,safesetid,selinux`. BTF was readable and real eBPF maps were writable. RuntimeGuard used its audit path and reported `evidenceMode=simulated`. The real cluster was exercised and the audit result carries the product's mode label. BPF-LSM syscall enforcement still needs a compatible kernel.

- Both Go suites passed. The captured operator run includes 2/2 Ginkgo envtest specs. The loader kernel test ran in the kind worker with real maps. It passed removal of stale exec, file and network rules, preservation of a second cgroup's entries and exec conflict handling. The earlier failed assertion used direct equality with a wrapped `ErrKeyNotExist`. Both outputs were retained.
- The operator and agent images rolled out, a signed decision was applied to the live Pod and the agent published signed evidence. The first verification verified the signature and bindings but rejected the authorization age of 22 s against a 15 s threshold. A precompiled verifier subsequently rejected four stale captures and accepted the fifth. The accepted report had `authorized_and_compliant=false`. The audit workload had denied device observations and no kernel denial was observed.
- Tetragon chart and app version 1.8.0 were run after stopping RuntimeGuard's agent. The chart used NRI hooks. A new named Pod produced six matching exported exec events, and the node hook log reported a successful request for that Pod. The chart manifest, effective values, image IDs, Pod UID, matching events and workload log are in the Tetragon validation record. Comparator pre-effect denial and parity were untested.
- Go tests use a real TCP listener for the mixed workload smoke check. They verify ten successful operations per class and ten connections accepted by the listener. The runner also records successful exec with child exit code 1 separately from a syscall error. It leaves the independent effect field unknown when the observer did not run.
- A short host check ran 600 successful exec operations with four goroutines. The runner reported 0.515 s user and 0.533 s system CPU for the concurrent window. GNU time reported 0.51 s user and 0.56 s system for the broader command lifetime. The per-goroutine CPU is unavailable. The raw record also shows a backwards step in the wall clock while its monotonic elapsed timer remained positive. This check is not a benchmark, and cross-machine clock uncertainty is unknown.

The final smoke record `raw/20261209T111218Z/` exercises the rebuilt agent image. It records `valid=true` with the original verifier defaults, and `authorized_and_compliant=false`. The real map regression also passed with this version. The dedicated cluster was deleted after validation. The post-cleanup inventory was empty.

The secret scan flagged seven `spec.derivation.tokenHash` values in policy snapshots. These are hashes of signed placement token content, not key material. Each flagged field was reviewed before publication.

A separate [short orchestration check](orchestration/README.md) records shared-worker scheduling, workload effects, startup interruption and replay of the policy and evidence joins.

The [corrected agent validation](corrected-agent-kind-20261209T1914Z/README.md) records the current image digest and an accepted signed proof from a dedicated kind cluster. The older evidence timestamp defect was checked in the agent regression test and in the subsequent Azure pilot.

## Reproduce the completed local checks

Build images with the existing Dockerfiles and create the dedicated cluster. Run the scripts from the repository root using the versions recorded in the raw directory. Make sure the dedicated name is unused and PyYAML is installed.

```sh
docker build -t runtimeguard-r1r2-operator:local operator
docker build -f ebpf-agent/Dockerfile -t runtimeguard-r1r2-agent:local .
kind create cluster --name runtimeguard-r1r2-20261209 --config deploy/kind/kind-config.yaml --wait 120s
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/validate_kind.py
```

If the first live proof is stale, use the prebuilt verifier and retain every later attempt.

```sh
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/check_live_evidence.py
kubectl --context kind-runtimeguard-r1r2-20261209 -n runtime-guard-agent-system delete daemonset runtime-guard-agent
helm install runtimeguard-r1r2-tetragon cilium/tetragon --version 1.8.0 --kube-context kind-runtimeguard-r1r2-20261209 --namespace kube-system --set rthooks.enabled=true --set rthooks.interface=nri-hook --wait --timeout 5m
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/check_tetragon_kind.py
kind delete cluster --name runtimeguard-r1r2-20261209
```

Tetragon installation assumes the official Cilium Helm chart repository and the NRI socket on the kind node. See [Tetragon runtime hooks](https://tetragon.io/docs/installation/runtime-hooks/).

The full local transition, comparator, load, loss and cost harness is unfinished. The signed status uses a single conformance field and gives `incomplete` precedence over a recorded violation while keeping observed counters. The current agent also logs a drop-counter read failure while emitting a zero interval delta. The loss block must distinguish a successful reading of zero from a missing reading, keep interval and cumulative scope explicit, separate observed violations from loss, and retain every signed sequence. This validation did not exercise real event loss or claim an appraisal semantics change.
