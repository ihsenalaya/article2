# LEGACY · Worker observations

[worker.py](worker.py) reads local Linux files, CRI and the agent's BPF counters on worker A. It makes no cluster changes and never writes an output file. The supervisor must drain stdout continuously and archive each JSON line, stderr and the process exit status. Use Python 3 in the host PID, cgroup and time namespaces, with permission to read the host process files, containerd and BPF maps. Deploy [profile_read.py](profile_read.py) alongside the worker script. Names and container arguments of unrelated processes are excluded. Paths outside the Kubernetes hierarchy and init.scope are hashed.

## Sequence

1. Before changing the effective masks, capture the `baseline` photo at sequence zero. Confirm the preconditions in [PROFILE.md](PROFILE.md). Apply the registered restrictions through the separate supervisor.
2. Before each attempt collect the active kubelet maxPods and Node CPU and Pod capacity. Bracket remote observations with qualified clock bounds. The `stamp` command provides a time reference on the worker. Keep the UTC and monotonic readings with the boot ID. Use a fresh namespace, attempt ID and stop path. Start `watch` on a dedicated channel with the next sequence number. Await the `ready` record before launching any Pod.
3. At the E1 freeze, preserve the pilot measurements. For E4 only, launch `hold` on another channel. Wait for its terminal `held` record. Keep the API and process watches open throughout. Preserve the actual delay from the pilot freeze to the start of the fixed observation window.
4. After the final observation and before removing any Pods, the supervisor makes the designated stop marker visible. The watcher then makes one final in-window scan, an after scan and a final BPF read. Wait for `closed` and successful exit. Read the Node and active kubelet configuration again. Reconcile all sources before cleanup. Continue with the returned `next_seq`.
5. At session end, collect a `restored` photo after the supervisor restores the original effective masks. Verify the complete session with [profile_check.py](profile_check.py). Preserve failed and partial observations with each attempt.

Typical invocations from the worker directory follow. They belong on separate channels where indicated above.

```sh
python3 -Bu worker.py photo "$SESSION" baseline 0
python3 -Bu worker.py stamp
python3 -Bu worker.py watch "$SESSION" "$ATTEMPT" "$NAMESPACE" "$SEQ" "/var/tmp/rg-legacy/stop-$ATTEMPT"
python3 -Bu worker.py hold "$SESSION" "$ATTEMPT" "$NAMESPACE"
python3 -Bu worker.py photo "$SESSION" restored "$NEXT_SEQ"
```

The `hold` input is a single JSON line with `uids` and `trial_start_ns`. The latter is `ready.window_ns[0]` from the worker. Supply Pod UID strings or objects with `uid` and `cid` if full CRI IDs are already known. Include all 100 application Pod UIDs. The collector accepts 4 or 10 for excluded pilots as well. A bare array is supported for diagnostics only. It lacks a bound on the start of the preceding creation phase. The formal overlap checker requires 100.

## Evidence

- `photo` returns the worker snapshot directly. In the watcher the same object is in `sample` for `kind=profile`. The sequence covers before, during and after scans. The watcher targets four seconds between scan starts, within the ten-second bound of the draft profile. The default watchdog timeout is 900 seconds, configurable with `--timeout`. The stop marker must be absent at launch.
- `inventory` includes the bounded CRI enumeration and worker observations of the application processes. CRI-SDK output is reduced to container ID, Pod UID, attempt and state for the requested namespace and the single `workload` container. Match the full ID and the systemd Pod UID in the process cgroup. Check the command locally for `sleep 3600` and bracket its verification with the process start ticks. Only the match result is exported. A job with no confirmed process must not be counted as running.
- The watcher records the agent identity via the holder of the counter map's file descriptor in the Kubernetes hierarchy. The beginning and ending agent identities must match. Both counter reads appear under `data` with `kind=counters`. The E4 observations additionally store their own `before` and `after` reads bracketing the fixed window. Each includes the raw BPF dump, map ID, per-CPU values, totals and a worker monotonic read interval. Keep the read-time residual between generated, emitted and dropped changes because the keys are sampled sequentially.
- The [registered agent's map definition](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/ebpf-agent/bpf/common.h#L58-L83) assigns keys 0–3 to generated, emitted, dropped and LSM hook entries. Each key has eight CPU slots, including the CPUs outside the user-space mask. A missing slot, key or changed map invalidates that counter comparison. These counters have node scope. The audit loader uses four tracepoints. Check actual agent mode, program attachment, signed-report mode and the LSM counter separately.
- `closed.window_ns` spans the process watch. The `applications` intervals enclose the first and last scans identifying each process. They support affinity checks. Use the independent CRI/PID and E4 endpoints for lifetime claims. Combine `closed` with the ordered `sample` objects and both Node receipts. Its `process_ledger_complete` initially covers only CIDs enumerated by the CRI. Require independent reconciliation of all requested names and UIDs against the Pod and CRI histories before accepting this flag. In particular, a missing CRI entry cannot establish that a Pod never ran.
- For E4, the pre-window `endpoint` and counter snapshot precede the `planned` record. The worker fixes L at plan time plus 250 ms and R exactly 40 s later. The second counter read and endpoint start at or beyond R. The same UID, CID, PID, start ticks, cgroup and application command at both endpoints support the inference that this process instance survived the interval. This tests lifetime, without asserting continuous CPU execution. Reconcile intermediate samples, restarts and exits. A different or unidentified process yields `complete=false` for that UID and remains available for diagnosis. Reconstruct genuine late starts and exits from the complete history when possible. Keep genuine shortfalls. Never bridge two CIDs to claim uninterrupted execution.
- Use the `held` fields with the external signed report receipts defined in [OVERLAP.md](OVERLAP.md). Exclude neither a negative result nor a timing ambiguity. The worker alone cannot verify signatures, establish report coverage or prove the integrity of the pilot's API watch.

The local tests use synthetic files and mocked commands only. Run `python -B -m unittest -v test_worker` from the script directory. A successful test run does not qualify the live worker.
