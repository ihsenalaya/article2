# LEGACY · CPU confinement on the existing worker

## Configuration and historical evidence

Use the existing `runtimeguard-worker-a`, a `Standard_D8s_v7`. Keep **eight logical CPUs online** (0–7). During the experiment the effective cpuset of each of `init.scope`, `system.slice`, `user.slice`, `kubepods.slice` and `azure.slice` is **0–1**. The fifth group was added after the initial excluded calibration. The [calibration record](CALIBRATION.md) documents this change to the original B1 design. The guest presents 0 and 1 as SMT siblings. Kubernetes continues to advertise eight CPUs. Kernel threads and interrupts can run elsewhere. Describe this explicitly as an eight-vCPU VM with user-space affinity restricted to two sibling logical CPUs. These data cannot establish the behavior of a native two-vCPU machine.

The [B1 source](https://github.com/ihsenalaya/article2/blob/1e3202b351daf5377fd03a89dc07ac765322ab26/campaigns/r1-r2-cpu-v2-20261209/experiments/B1/B1-R2-20261218-C/setup.py#L178-L217) records the mask change and effective restoration. Replay the pinned receipts in a repository that contains this commit. The following commands run locally from this directory. They require Python 3 and Git. The replay uses local Git objects without fetching, checking out files or importing code from the archive.

```sh
python -B profile_check.py --b1 .
python -B -m unittest -v test_profile_check test_profile_read
```

The [B1 archive](https://github.com/ihsenalaya/article2/tree/1e3202b351daf5377fd03a89dc07ac765322ab26/campaigns/r1-r2-cpu-v2-20261209/experiments/B1/B1-R2-20261218-C) yielded the following checks.

| Check | Historical result |
| --- | --- |
| Reservation, enrollment and restoration | Worker A, Standard_D8s_v7, same worker boot ID at enrollment and final check |
| Archived readings | 5 calibration attempts and 46 formal attempts, including B1-029 and its repeat. The formal total covers 45 positions. |
| File integrity and placement | 153 SHA-256 matches across config, Pod before and Pod after. All observed Pods on worker A. |
| CPU profile | All 51 configs report online 0–7, nproc 2, sibling list 0–1, the four effective masks 0–1, Node capacity and allocatable 8. |
| Restoration | Effective masks 0–7 and nproc 8, matching the initial values. |
| Task attribution | All 51 configs report both 0–1 and 0–7 in the field named `unconfined`. B1 stored distinct affinity strings without their task identities. The counts cannot establish which processes had access to CPUs 2–7. |
| Pod limit | The CPU receipts do not certify active maxPods. The historical replay returns null here. |

The result `historical_profile_only` confirms the archived configuration. LEGACY requires its own observations. The read-only modules profile_read.py and profile_check.py collect and check observations. The live supervisor and deployment scripts are separate.

## Worker snapshot

[profile_read.py](profile_read.py) reads local Linux files and emits one JSON object on standard output. It requires the host PID and cgroup namespaces, full visibility of user tasks, cgroup v2, and the worker's own procfs and sysfs. Run it on worker A only within an authorized session. The following illustrates one invocation. The pilot supplies unique identifiers and a contiguous sequence and archives stdout, stderr and the exit code.

```sh
python3 -B profile_read.py --session "$SESSION" --phase during --attempt "$ATTEMPT" --seq "$SEQ"
```

- Collect `baseline` before confinement and `restored` after restoring the initial effective masks. Omit `--attempt` for these two phases. Use `before`, one or more `during` and `after` samples under confinement for each attempt.
- The worker brackets each scan with `CLOCK_MONOTONIC` nanoseconds. Retain the hostname, boot ID, CPU online mask, thread siblings of CPU 0, the reader's own affinity and the four B1 effective masks plus the separate azure_mask. The reader samples these masks twice, at the beginning and end of the scan.
- For each visible user thread it records the PID, TID, start ticks, cgroup path and allowed CPU list. The reader excludes kernel threads using the Linux PF_KTHREAD flag and counts exited tasks separately. It checks start ticks around each read and records identities that disappeared or changed. It reads no command-line arguments or process environments. Protect the raw task records and retain a reproducible mapping if public identifiers require redaction.
- A scan is a sequence of reads. Short-lived tasks can appear and disappear between scans. Preserve the vanished-task counts, and investigate any gaps for the agent or a workload process. Failures to read required fields must remain visible. Missing process observations provide no evidence of confinement. Keep observer overhead and cadence measurements from the excluded pilot.

## Offline LEGACY receipt

Use [profile_check.py](profile_check.py) on a normalized session JSON assembled from the independent pilot, worker, Kubernetes, CRI and reservation logs. The acquisition adapter must preserve the raw sources and their hashes. The validator checks the supplied observations. It has no cluster client and cannot establish upstream collection completeness by itself.

```sh
python -B profile_check.py --session SESSION.json
```

The top level has `session`, `node`, `vm_size`, `boot_id`, `baseline`, `attempts` and `restored`. Use the original worker snapshot objects for baseline, restored and the samples in each attempt. Their global sequence begins at zero. Bind the node and SKU to the reservation and guest boot ID to the Kubernetes Node. Use one worker monotonic time domain throughout. Preserve the source UTC times and event-specific uncertainty of every remote observation. The normalized time pairs must cover the entire uncertainty interval after projection onto the worker clock.

Each entry in the ordered `attempts` array has the following fields.

| Field | Source and interpretation |
| --- | --- |
| `attempt`, `window_ns` | Unique attempt ID and worker monotonic start/end of the observation interval. Cover all E1 creation and tracking, including the E4 hold if applicable. Retain the narrower outcome windows separately. |
| `api_before`, `api_after` | Each has `session`, `attempt`, `node`, `boot_id`, `read_ns`, `max_pods`, `capacity` and `allocatable`. The time pairs bracket the attempt. Read the active kubelet maxPods as integer 110 and both Node quantities as strings `cpu = "8"` and `pods = "110"`. Preserve the source replies. |
| `agent` | Host process identity of the enrolled agent, with integer `pid`, `start_ticks` from proc stat field 22 and full unified `cgroup` path. |
| `applications` | Array of application process identities with the same fields plus `uid` and `observed_ns` giving a conservative interval of confirmed execution. Preserve each restart separately. Bind the list to CRI lifetimes and the deployment roster. |
| `process_ledger_complete` | Boolean true only after reconciling all requested Pods, absences and process lifetimes against the independent records. |
| `samples` | The ordered worker snapshots. The before scan ends by the window start, during scans fit inside the window and the after scan begins at or beyond the window end. |

The largest measured gap in the 25 formal attempts was 4.953 s (rounded up). The checker allows at most ten seconds from the start of one scan to the end of the next within an attempt. For a short E1 run, schedule a scan inside the observation envelope without extending the E1 outcome cutoff. Qualify scan cost and timing in the excluded pilot and freeze the cadence before measurement. Scans are discrete checks. Preserve host configuration change logs and reconcile them with the complete monitoring stream.

A valid receipt requires matching worker, boot, phases and sequence, a visible host PID 1 in init.scope, correct CPU and Pod capacity, stable effective masks and every captured user thread restricted to a subset of CPUs 0–1 during confinement. The same agent process must appear in all three phases of its attempt. Every application known to be running over an entire scan must appear with its bound process identity. The result lists unsampled processes separately. Cross-check the set of definite E4 runners against the observed UID set and their individual container identities. A brief lifetime with no scan remains unverified. The restored check concerns effective masks and reader affinity. Preserve the initial configured masks and the exact restoration action separately.

Exit 0 produces `profile_checked` for session input. Exit 2 reports `invalid_profile`. Keep every failed check and its underlying records. A profile failure excludes a claim of operation under the planned CPU conditions until investigated. It cannot turn a measured scheduling refusal, an application exit or a missing report into a successful observation.
