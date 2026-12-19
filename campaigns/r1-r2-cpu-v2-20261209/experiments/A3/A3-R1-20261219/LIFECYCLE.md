# A3 launcher lifecycle on worker A

The unit of acquisition is one wave of Pods in `run-rgs-a3-<id>`. The observer receives a 12-digit lowercase hexadecimal wave identifier. Its input contains no credentials, arbitrary paths or additional commands. The controller starts the observer before Pod submission and keeps the Pods available through collection. The observer uses the existing runtime and a private tracefs instance. It installs no runtime hooks and changes no containerd, kubelet or global tracing configuration.

## Clock and observed events

All lifecycle and release calculations use the worker's `CLOCK_MONOTONIC_RAW` domain within a single boot. The worker selects `mono_raw` in the private instance and reads back the active clock on both boundaries. This differs from the earlier S8 selection of `mono`. The two `mono_ns` readings are independent diagnostics. The analysis does not subtract them from raw timestamps. Neither Kubernetes timestamps nor the civil timestamps printed by containerd and CRI logs enter these intervals.

| Output | Observed event | Interpretation |
|---|---|---|
| `created_ns` | Kernel `cgroup_mkdir` for the launcher's containerd scope | Creation of the execution cgroup. Container metadata may already exist at this time. |
| `started_ns` | Kernel `sched_process_exec` for `/runtime-guard-launcher` | Successful exec of the launcher image. The first call in Go main occurs later. |
| `container_create_seen_raw_ns` | Worker reader receives the containerd `/containers/create` notification | Upper observation bound on metadata creation. The transport, serialization and reader can delay delivery. |
| `task_create_seen_raw_ns`, `task_start_seen_raw_ns` | Reader receives the corresponding task events | Additional identity and lifecycle checks. Both notifications can arrive after exec. |

The trace text contains six decimal places in seconds. Replay converts those digits directly to integer nanoseconds. The representation permits one microsecond of uncertainty per endpoint. Multiplication by 1,000 does not yield nanosecond precision. The notification reader timestamps each completed read, so multiple lines returned together can have the same receipt timestamp. No order is inferred from that coincidence. There is no direct timestamp of CRI RPC completion in these records. The launcher's policy-ready time, first check and release decision supply the three timestamps used for the margin decomposition.

## Capture and retention

1. The controller reads the first JSON line and requires `ready=true`, the intended wave and boot, and the active raw trace clock. The observer has opened the trace pipe and attempted the local `ctr -n k8s.io events` subscription. A running subscriber at this point does not guarantee delivery. Check coverage per launcher after the wave.
2. While the controller submits Pods and obtains their records, the observer consumes trace and event pipes concurrently. It reads a process cgroup immediately on a launcher exec when possible. A short-lived launcher can exit before this read. Only the launcher's exact executable and consistent cgroup observations produce a process witness. The observer does not poll every process on the node.
3. Before deleting any Pod, the controller sends the single line `stop`. The observer drains queued notifications, stops the instance, checks per-CPU loss counters and inventories launchers using scoped CRI history and the kubelet's log links. The output retains only launcher evidence tied to the wave. The event projection contains topic, container ID, local receipt time and task PID when applicable. It excludes unrelated payloads. The worker does not persist the unfiltered stream.
4. The worker copies each named launcher's `0.log` directly from its Pod directory. It uses directory-relative opens without symlink traversal and accepts a regular, nonempty file of at most 128 KiB. `logs[cid]` keeps the complete UTF-8 lines with CRI headers, without line terminators. `log_errors[cid]` records failures. Compare these lines with the Kubernetes API response independently. They are two reads of one launcher record.
5. The second JSON line contains the retained evidence, boot and clock checks, loss counters, termination reason and cleanup status. The observer waits at most 550 seconds for the stop request. EOF, timeout, malformed input or interruption fails the acquisition. Normal and error exits attempt to close the subscriber and remove only the trace instance created by this invocation. The controller must verify cleanup independently after a forced kill or transport failure.

## Offline attribution

Call `linkage.correlate(ready, finish, uid, cid)` with the API Pod UID and full 64-digit launcher container ID, omitting the `containerd://` prefix. Match the Pod UID with hyphens replaced by underscores and the full container ID within a single systemd scope. Require one namespace-scoped launcher identity per UID. The task events provide a host PID. A kernel cgroup attachment for that scope or a consistent live process witness can also identify the launcher. A PID, task name or timestamp alone cannot resolve ambiguous waves. Reject conflicting identities, repeated primary events, clock changes, positive loss counters, missing counters or timestamps outside the acquisition interval.

Each optional missing notification stays null. A successful kernel correlation alone does not establish a containerd metadata observation. Report any such gap separately and require the relevant notifications when qualifying complete metadata coverage. The offline checks do not replace the controller's checks of application records, Pod and policy identities, generation or independent worker restoration.

Run `python3 -B -m unittest -v test_linkage` from this directory. The fixtures model S8-style trace lines, concurrent launches and delayed notifications. They exercise attribution and replay without connecting to a runtime or changing tracing settings. Actual topic serialization, active clock, timestamp precision and complete notification coverage require a live pilot check.
