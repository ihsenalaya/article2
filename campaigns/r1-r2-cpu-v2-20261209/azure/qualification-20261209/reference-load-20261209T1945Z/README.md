# Azure reference load pilot

Ten workload Pods, five per role, ran on `runtimeguard-worker-a` with kernel `6.8.0-1064-azure`. RuntimeGuard and Tetragon were absent during the reference workload. The unchanged Kubernetes cluster and native protections remained in use. The listener bound to the private interface of the separate pilot VM. The image was built from source commit `1181276a4adf24e4f0af72a34ed423012decaba3`. [Image identity](workload-image-input.json), [workload manifests](qualification/reference-workloads.json), [Pod and cgroup identities](qualification/reference-workload-identities.json).

Each Pod offered 9 operations/s, using the existing `perf-workload` binary with one exec, one file read and one TCP connection per batch. All Pods shared the planned start on the worker's monotonic clock. The largest observed measurement-start lag was 1.603 ms.

| Phase | Duration (s) | Scheduled | Completed within window | Not started | Errors |
|---|---:|---:|---:|---:|---:|
| Stabilization | 60 | 5,400 | 5,400 | 0 | 0 |
| Measurement | 180 | 16,200 | 16,200 | 0 | 0 |

The measured window completed **90.00 operations/s** at 90 offered operations/s. The independent listener recorded 7,201 accepts, matching the successful TCP operations across both phases and one preceding positive connection. The replay verifies the file fixture digest, exec exit code and per-attempt workload accounting. Aggregate listener counts support the network result. [Listener journal](qualification/reference-listener.jsonl), [independent replay](replay.json), [10 s throughput bins](throughput.csv), [counts by operation class](operation-classes.csv).

Summed process CPU during the measured windows was 7.413 s for the ten workloads, or 457.6 µs per attempted operation. The worker sampler retained 180–180 memory samples per Pod inside the measurement window. The maximum sampled memory among Pods was 5.46 MiB. It measured 0 additional throttling events across 10 cgroups between their first and last samples. [Cgroup journal](workload-cgroups.jsonl), [collection script](collect-cgroup-samples.py).

The 10 s bins show the throughput recorded by one reference pilot. [PDF](reference-throughput.pdf), [PNG](reference-throughput.png).

The remaining Tetragon and RuntimeGuard load conditions require the same candidate rate and workload profile. This reference pilot contributes zero formal repetitions. The previous RuntimeGuard deployment was restored after the workload namespace was deleted. An independent Azure query confirmed all four deallocations. [Execution code](execution-code-commit.txt), [session](session.json), [deallocation](deallocation.jsonl), [Azure power states](final-power-state.json).

## Replay

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/reference-load-20261209T1945Z"
python3 "$camp/azure/replay_reference_load.py" --record "$record" \
  --out /tmp/runtimeguard-reference-replay.json --csv /tmp/runtimeguard-reference-throughput.csv
cmp "$record/replay.json" /tmp/runtimeguard-reference-replay.json
cmp "$record/throughput.csv" /tmp/runtimeguard-reference-throughput.csv
python3 "$camp/scripts/plot_reference_load.py" \
  --csv "$record/throughput.csv" --out /tmp/runtimeguard-reference-throughput.pdf
```
