# Short kind orchestration validation

The dedicated `runtimeguard-r1r2-orchestration` cluster used Kubernetes v1.35.0, containerd 2.2.0 and Linux `6.6.87.2-microsoft-standard-WSL2`. The worker had cgroup v2 and readable BTF. Two workload Pods ran on that worker. A Pod on the control plane independently recorded TCP accepts. The three positive conditions used the same image, 9 scheduled operations per second per Pod, 2 seconds of stabilization and 4 seconds of measurement.

The orchestrator uses the worker's Linux monotonic clock for all Pod phase boundaries. It records planned and actual starts and rejects trials that miss the startup checks or short-run timing tolerance. Clock steps in the command records are visible in UTC. Phase alignment and elapsed durations use monotonic timestamps. The single-worker check leaves cross-worker alignment and clock uncertainty open.

| Condition, initial run | Operations linked | Independent TCP accepts | Largest planned-to-actual measurement start lag |
|---|---:|---:|---:|
| Reference | 108 | 36 | 1.18 ms |
| RuntimeGuard audit | 108 | 36 | 0.97 ms |
| Tetragon observation | 108 | 36 | 1.36 ms |
| Interrupted startup | 0 | 0 | — |

Counts span stabilization and measurement. Each successful row contains 18 stabilization and 36 measurement operations per Pod. Exec success was checked with the child exit status, file reads with the SHA-256 digest of the fixture bytes, and connections by matching the client address and port in the listener journal. The interrupted run retained `ErrImageNeverPull` and the other Pod's pending schedule. It recorded no timed attempts. That condition tests journal preservation before a window starts.

The two RuntimeGuard Pod identities were matched to their decisions, applied policy generations and cgroups. The default verifier accepted 15 signed evidence sequences for Pod A and 14 for Pod B. The agent reported `evidenceMode=simulated` on its audit path, with local-only polling and evidence intervals of 1 and 2 seconds. The initial Tetragon 1.8.0 run with NRI exported four `process_exec` events with the correct Pod UID and container ID per Pod, including the workload entrypoint. None named `/bin/true`, which prompted a repeat with a collection stop condition tied to the workload binary.

In [the repeat](kind-run-02/status.json), the reference and interrupted startup checks passed and the RuntimeGuard workloads completed all 108 operations. The RuntimeGuard journal had 28 valid appraisals, one failed authorization freshness check with an age of −11 seconds, and one signed record with no matching policy in the archive. The appraiser returned exit code 2 and the orchestrator retained the failed condition.

The [comparator recovery](kind-tetragon-recovery/status.json) used the same retry cluster and listener after removing both RuntimeGuard components. Its two workload Pods completed 108 operations, with 36 matching TCP accepts. The bounded exporter capture retained six process events per Pod, including two `/bin/true` events per Pod. [Offline replay](replay-tetragon-recovery.json) confirmed the Pod UID and container ID on each exported event. The capture stopped once both Pods had matching workload-binary events. Export completeness over all 36 workload exec attempts was unmeasured.

The short runs establish local scheduling, positive operation accounting, interruption handling, signed proof collection and comparator observation. BPF-LSM denial, comparator equivalence, full-system CPU and memory measurements, permission transitions under load, saturation and loss still require their respective protocol checks. The recorded rates are local validation inputs. The worker's `securityfs` LSM list was unavailable in the orchestration capture. The earlier cluster check on the same WSL2 kernel found the active LSM list without BPF. The dedicated retry cluster was deleted and the [final kind inventory](kind-inventory-final.json) was empty.

## Reproduce

Run from the repository root in WSL with Docker Desktop, `kind.exe`, `kubectl.exe`, Linux Helm, Go and Python. Start with an unused dedicated cluster name. Configure the `cilium` Helm repository with `helm repo add cilium https://helm.cilium.io/` if it is absent. The native Windows tools reach the Docker Desktop kind cluster. The policy and evidence collectors run in WSL.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
cfg="$PWD/operator/bin/r1r2-orchestration.kubeconfig"
out="$camp/local/orchestration/reproduction"
mkdir -p operator/bin
win_cfg=$(wslpath -w "$cfg")
docker.exe build -f operator/Dockerfile.perf-workload -t runtimeguard-r1r2-perf:orchestration operator
docker.exe build -t runtimeguard-r1r2-operator:local operator
docker.exe build -f ebpf-agent/Dockerfile -t runtimeguard-r1r2-agent:local .
for tool in collect-evidence verify-evidence gen-keypair mint-test-decision; do
  go -C operator build -o "bin/r1r2-$tool" "./cmd/$tool"
done
kind.exe create cluster --name runtimeguard-r1r2-orchestration \
  --image kindest/node:v1.35.0 --config "$(wslpath -w "$PWD/deploy/kind/kind-config.yaml")" \
  --kubeconfig "$win_cfg" --wait 120s
python3 "$camp/scripts/run_kind_trial.py" --kubeconfig "$cfg" --out "$out"
python3 "$camp/scripts/verify_orchestration_records.py" --run "$out" --out "$out/replay.json"
```

The workload source is commit `63ea425`. Its image ID and those of the deployed components are in the recorded Pod manifests. The validation workload image was built as `runtimeguard-r1r2-perf:orchestration`, with OCI image index digest `sha256:79c626d697cd6a2bc887d7b32ac3ae63bf7126799fab321d4e9c5c021c362a7c`. The RuntimeGuard operator and agent reuse the [effective local manifests](../raw/20261209T111218Z) with shorter audit intervals. Run outputs include the command journal, original Pod logs, listener observations, policy and evidence streams and per-receipt appraisal results. [The replay record](replay.json) checks rows against the archived logs and sources, including the Pod UID, cgroup and generation of each valid proof.

For a run that fails during RuntimeGuard appraisal, the isolated comparator can be recovered while the original cluster and listener are still running. The resume command checks the listener UID, uses a new output directory, and leaves the prior status in its original journal.

```sh
retry="$camp/local/orchestration/reproduction-tetragon"
python3 "$camp/scripts/run_kind_trial.py" --kubeconfig "$cfg" --out "$retry" --resume-tetragon-from "$out"
python3 "$camp/scripts/verify_orchestration_records.py" --run "$retry" --condition tetragon --out "$retry/replay.json"
```

Delete the dedicated cluster after recording the results.

```sh
kind.exe delete cluster --name runtimeguard-r1r2-orchestration --kubeconfig "$win_cfg"
```
