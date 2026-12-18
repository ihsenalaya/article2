# F4 · Offline qualification of one attempt

The [validator](f4_qualification.py) checks one normalized receipt and replays its fixed-count Go result. Its input is a local directory and the typed row from [the proposed roster](f4_plan.py). It has no cluster client. Run the synthetic tests locally with `python -B -m unittest -v test_f4_qualification`.

```python
from f4_qualification import qualify

record = qualify(folder, row)
```

The six output fields are `slot`, `attempt`, `uid`, `stdout_path`, `stdout_sha256` and `qualification`. The path is relative to the attempt directory. [Assembly](f4_assemble.py) rebases it against the index location. A valid formal attempt or its valid technical replacement returns `passed`. A valid excluded pilot returns `pilot`. Any missing required input or inconsistency raises `ValueError`. Qualification addresses the acquisition conditions. A measured operation error, a real loss, a negative evidence verdict or a completely observed absence of evidence remains an outcome to report.

## Attempt directory

Archive the original command, supervisor and transport logs, raw interval observations, profile scans, per-CPU reads, API and BPF replies, clock probes, signed objects, verifier inputs and outputs, and cleanup records. Preserve the hashes and provenance of these records before removing the resources. The following four files are the normalized inputs to this check.

| File | Contents |
| --- | --- |
| `receipt.json` | One JSON object carrying `schema` equal to `f4-v1`, `slot`, unique `attempt`, Pod `uid`, `kind`, `retry_of` and `sha256`. |
| `stdout.json` | Exact stdout bytes from one invocation of the pinned generator. Preserve the complete worker array. |
| `stderr.txt` | Exact diagnostic bytes, including an empty file for empty stderr. |
| `observations.json` | One object joining the acquisition evidence for this attempt, as specified below. |

The receipt's `sha256` object maps the three other filenames to the lowercase SHA-256 of their exact bytes. Use ordinary files under the attempt directory. Reject duplicate JSON keys. Keep the hashes of the receipts in the independent campaign ledger.

Use `kind = pilot` for excluded calibration, `formal` for an initial measurement or `retry` for a new attempt after a technical failure. A pilot in this format uses the same fixed-count parameters as its roster cell. Shorter functional controls belong in a separate calibration log. A pilot and an initial formal attempt use null `retry_of`. A replacement supplies the parent's `slot`, `attempt`, `kind`, `uid`, `status` equal to `technical_failure` and `reason`. A failed creation can have a null parent UID. Each replacement needs a different attempt ID and fresh Pod. Keep the excluded directory, partial records and diagnosis. Verify the parent against the actual technical exclusion during assembly. A low rate, CPU increase or measured error count never justifies selecting a replacement.

## Observation object

The following fields define the normalized contract. Keep a direct link between each normalized field and the underlying measurement in the acquisition archive.

**Identity and isolation.** Repeat `slot`, `attempt` and `uid`. Set `node` to `runtimeguard-worker-a`, `vm_size` to `Standard_D8s_v7`, and `clock` to `CLOCK_MONOTONIC`. Record the host `boot_id`, enrolled `agent_uid`, application container `cid` as the full 64-digit lowercase hex ID without a runtime prefix, and positive integer `cgroup` verified for that container. Use canonical UUIDs for Pod identities and the boot ID. Record the observed `restarts` and `agent_restarts`, both zero. The booleans `exclusive`, `previous_absent` and `stream_complete` require a reconciled reservation, clean prior state and complete observation journals respectively.

**Build identity.** Record the live `image`, `agent_image` and `binary_sha256` of the measured executable. The workload pin comes from the [corrected QCPU generator](../../../qcpu/cloud/generator.txt), the agent from [the image manifest](../../../qcpu/images.json), and the executable from [the local build manifest](../../../qcpu/local/binaries.sha256). The [archived control](../../../qcpu/cloud/README.md#generator-correction) shows that the original scratch image lacked the executable target. The replacement adds BusyBox while retaining the same generator binary and numeric user.

**Measurement interval.** All absolute time values are integer nanoseconds in the same worker boot's monotonic clock. For remote observations, retain original timestamps and project the outer uncertainty bounds into this time domain. Use the latest possible readiness time for `ready_ns` and conservative order checks before normalizing remote events. The `invocations` array holds exactly one item. Supply its tokenized `argv` from the roster, `target` equal to `/bin/true`, generator `pid`, `start_ticks` from proc stat, matching `cgroup`, zero driver `exit_code`, and `read_ns` pair enclosing the invocation. This outer interval must contain the wall duration reported by the generator. [Metric replay](METRICS.md) checks CPU accounting and work counts from the pinned binary. Do not add process or child CPU time again.

**Profiles.** The `profiles` array consists of one `before`, at least one `during` and one `after` sample. Keep them chronologically ordered with bounded non-overlapping reads. Qualify acquisition overhead in the pilots. Each sample has the fields below.

| Fields | Interpretation |
| --- | --- |
| `phase`, `read_ns`, `clock_offset_ns` | Phase, local read start/end pair and signed lower/upper bounds on worker time minus pilot time from contemporaneous clock observations. Retain the probes needed to replay each projection. |
| `uid`, `cid`, `cgroup`, `boot_id`, `agent_uid` | Match the originally enrolled identities. |
| `online`, `siblings`, `slices` | Online range 0–7, CPU 0 siblings 0–1. Use Linux range notation with ASCII hyphens. The five effective masks for `init.scope`, `system.slice`, `user.slice`, `kubepods.slice` and `azure.slice` must all equal the selected range. |
| `agent_mask`, `pod_mask`, `outside_mask_threads` | Effective agent and workload masks and measured count of user threads outside the profile. Require zero after a complete user-thread scan. Keep kernel thread accounting separate. |
| `mode`, `hooks` | Agent in `audit` for both conditions. Record attached program IDs keyed by `trace_execve`, `trace_open`, `trace_openat` and `trace_connect`. Verify that the four distinct IDs remain stable. |
| `pid`, `start_ticks`, `generator_mask` | During the invocation only, independently identify the generator process and verify its affinity in the measured container. |

**Tracking.** Each boundary sample also supplies `lookup_complete`, `config_map_id`, `entry`, `decision_uid` and `policy`. The lookup must succeed against the actual container cgroup and the same map ID at both boundaries. Set top-level `tracking_continuous` only after checking for intervening changes in the enrollment, policy and map observations.

- ON requires the live decision UID. Supply the policy's `uid`, positive `generation`, `target_uid`, `mode` equal to `audit`, `decision` equal to `active` and populated `enforcement_ready_at`. Verify that the same decision and policy generation apply at both ends. The observed map entry has the measured `cgroup`, `mode` equal to `audit`, zero `benchmark_mode`, zero `deny_override` and `policy_matches` true after independent comparison with the expected policy.
- OFF requires explicit null values for entry, policy and decision UID after successful lookups. Allow at least three seconds between readiness and invocation. The audit agent and programs stay present.

**Counters and reports.** At both boundaries supply `counters` with integer `map_id` and eight unsigned readings in CPU order 0–7 for each of `generated`, `emitted`, `dropped` and `lsm_hook_entered`. Check monotonicity per CPU and zero LSM entries under audit. These are node-wide readings. Keep any difference between generated and emitted plus dropped changes for analysis because the keys are read sequentially. Do not infer a workload-specific drop count from the node delta.

The top level has `collected_ns` for the end of observation, `watch_complete`, `revisions`, `reports` and `report_coverage`. ON keeps the watch open at least 35 seconds after the invocation. Supply one record per distinct signed revision with its archive `sha256`, Pod `uid`, `node`, `policy_uid`, `generation`, audit evidence `mode` equal to `simulated`, and both external verifier decisions `valid` and `authorized_and_compliant`. Positive authorization requires both decisions. Use `observed` for recorded reports or `observed_absence` for a complete watch with independently confirmed zero revisions. OFF uses zero revisions, an empty array and `not_applicable`. The verifier and raw archive must provide the underlying signature and policy checks.

**Cleanup.** The `cleanup` object identifies the same `uid` and `cgroup`. Record `requested_ns` at or after collection and `checked_ns` after the request. Require confirmed `pod_absent`, `binding_absent`, `policy_absent`, `decision_absent` and `evidence_absent`. Reconcile the current namespace and UID even when no eBPF entry was expected.

## Limits

The validator checks consistency of the supplied records and file integrity against the receipt. An independent acquisition review must establish the actual deployment, completeness of the observer, binding of each raw record to the trial, provenance of the executable and integrity of the ledger. The CPU profile applies to this worker with eight online CPUs. The two-thread configuration uses sibling logical CPUs. Session-wide restoration and verified Azure deallocation require separate receipts. The [unit tests](test_f4_qualification.py) use synthetic data only.
