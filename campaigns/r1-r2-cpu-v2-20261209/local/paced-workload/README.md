# Paced workload validation

The existing `perf-workload` binary supports a paced mode for the prescribed exec, file and TCP operations. Run it as the Pod's main process by setting its command to `/perf-workload`. Fixed-count mode still produces the original output shape when the pacing flags are omitted.

The paced mode requires `--run-id`, `--role`, `--offered-ops-per-second` and `--duration`. It accepts a separate `--stabilization` window. For `--op=mixed`, `--mixed-cycle` specifies the batch's operation order and proportions. `--batch-repeats` repeats that cycle inside each batch. Pacing is per Pod. Planned phase durations and the per-Pod load used in formal tests still need to be fixed in the protocol.

Each JSONL phase contains a start record, batch observations and a summary. For each phase, scheduled operations equal started operations plus operations not started. Missed batches remain in the journal and are not issued as a late burst. Successful operations that finish inside the phase contribute to completed throughput. The batch elapsed time uses the local monotonic clock. CPU covers one process-wide window and waited children, including instrumentation and any operation that finishes after the requested deadline. Retain the overrun and missed work when interpreting a saturated phase. The elapsed time and scheduled rate are recorded alongside the configured rate.

The specific local verification uses two Pods, each with a target of 12 operations per second. It runs two seconds of stabilization and three seconds of measurement using exec, file and TCP on each cycle. A separate TCP listener on the control-plane node counts accepted connections. Both Pods completed 36 of 36 scheduled measurement operations. The separate listener recorded 40 of 40 successful connections across both phases. That check validates real operations, pacing and accounting with a live endpoint. It provides no system cost comparison or BPF-LSM denial result.

## Reproduce the local check

Use an unused dedicated cluster name and a disposable kubeconfig. Build the image with `operator/Dockerfile.perf-workload` as `runtimeguard-r1r2-perf:paced`, using `operator/` as its build context. Create the dedicated kind cluster `runtimeguard-r1r2-paced` using `deploy/kind/kind-config.yaml`. The available Windows Docker and kind clients were used for this validation.

After kind has written the kubeconfig and both nodes are Ready, run:

```sh
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/validate_paced_kind.py \
  --kubeconfig operator/bin/r1r2-paced.kubeconfig \
  --out /tmp/runtimeguard-paced-kind-check
```

The first attempt was started before kind wrote the kubeconfig. Its error is retained under `kind/`. The retry uses a separate output directory. No kubeconfig was published. Delete only the dedicated validation cluster after saving the results.
