# F4 preparation · CPU cost and achieved throughput

**Offline proposal for R2.7 §3.** No new F4 pilot, workload or Azure allocation. Execution requires the author's next decision. LEGACY has priority. The Git archive replay and synthetic tests are separate from new observations.

## Why measure again

In the submitted study, 18 of 24 CPU estimates used overlapping intervals for a process and its completed children. The same CPU time could be counted multiple times. Withhold the affected CPU numbers, including 4.35 ms per operation, and any dependent comparison. [Historical replay](HISTORY.md) retains the 24 observed throughputs with separate source revisions. Do not divide a historical aggregate by concurrency.

## Proposed experiment

[roster.csv](roster.csv) contains **48 positions** and 270,000 attempted executions. Use one existing worker A, a D8s_v7, with user processes limited to two sibling logical CPUs or allowed all eight. Identify these as affinity configurations on the same VM. CPU count reported to Kubernetes stays at eight, with the same memory, kernel and interrupt placement rules. The two-CPU profile cannot reproduce a native two-vCPU, 8 GiB VM. Confirm the choice when authorizing execution. No new VM, resizing, second worker or GPU is planned.

- The unit is a fresh Pod. Each of three replication blocks crosses both CPU profiles, both tracking states and concurrency 1, 2, 4 and 8. [f4_plan.py](f4_plan.py) fixes the order with a documented seed. Alternate profile order across blocks. Use neighboring ON and OFF Pods in alternating order and match profile comparisons within each block. This is a proposed order for the rerun.
- Pin [QCPU images](../../../qcpu/images.json), verify live image IDs and the [build](../../../qcpu/build.sh) from [the corrected generator](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/operator/cmd/perf-workload/main.go#L285-L348). Use the [qualified cloud generator](../../../qcpu/cloud/generator.txt) at digest `sha256:d71e3971b49bb71c363172219173e52fdf46bd74a44d519aa58d6731ff704203`. The initial scratch image in images.json lacked /bin/true. Its [failed control](../../../qcpu/cloud/records/scratch-exec.json) and the [BusyBox-based replacement](../../../qcpu/cloud/Dockerfile.perf) explain why the generator pin differs from that list. Confirm that the running executable matches the pinned build before measurement. Retain the agent, kernel tracepoints and image in both conditions.
- ON uses an enrolled tracked Pod in audit mode after policy activation and EnforcementReady. OFF uses a fresh untracked Pod without decision or policy and the historical three-second settling period. Check actual cgroup membership and policies at both ends. Follow the [historical ON](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/scripts/run-f4.sh) 35-second evidence wait outside the timed interval. Record direct loss-counter readings and report identities separately. OFF has no per-Pod report requirement.
- Run one fixed-count exec invocation per attempt with the exact arguments in the roster. Every generator worker invokes /bin/true 1,500 times. Keep per-worker completion/error totals and a single enclosing CPU interval. The rate-controlled mode is inapplicable. Never add child costs for a second time. Check the [metric contract](METRICS.md).
- Before live work, verify exclusive use of the lab and remaining budget, qualify both CPU profiles in excluded pilots, check freshness and cleanup by UID, retain the before/during/after clock probes and record process affinity. Preserve all original stdout, stderr, status, timestamps, CPU settings and digests before cleanup. Mark instrumentation failures separately and retry under fresh attempt IDs. Preserve actual operation failures. Restore the original effective CPU lists and workload configuration, verify deallocation and deliver the recordings independently of LEGACY.

## Offline checks

Run from this directory in a repository with the original v1.0.0 tag.

```sh
python -B f4_preflight.py
python -B f4_history.py
python -B -m unittest discover -s . -q
python -B f4_plan.py
```

For future data, use `python -B f4_assemble.py ARCHIVE OUTPUT` with a fresh output directory outside the archive. Keep one subdirectory per attempt named after its identifier, with the [qualification records](QUALIFICATION.md). The assembler checks every receipt and writes attempts.csv, index.csv and metrics/ to the output directory. Review any technical exclusion using its exclusion.json file containing slot, attempt, classification equal to technical and reason. A replacement must identify the actual excluded predecessor with matching UID, kind, slot and reason. Do not retain duplicate successful attempts in an accepted roster. The assembler refuses incomplete grids or exclusion of an evaluable record.

To repeat only the comparison from the qualified index, use `python -B f4_compare.py OUTPUT/index.csv NEW_RESULTS --archive ARCHIVE`. The index needs one row per slot with slot, attempt, uid, stdout_path, stdout_sha256 and qualification. Supply only passed acquisition receipts, retaining any operation errors. Store paths relative to the archive. Archive every excluded attempt and the actual profile and tracking checks separately. The comparison program checks the roster and hashes, consumes the external qualification and independently replays the generator metrics. It cannot certify deployment conditions from stdout alone.

The planned output includes per-trial metrics and paired deltas of eight minus two CPUs for each tracking condition, plus ON minus OFF within a CPU setting. Each comparison gives all three block estimates, their mean and a descriptive 95% Student interval with two degrees of freedom. These repetitions on one machine warrant no general capacity claim. The [offline preflight](preflight.json) replays the original scratch failure and both successful single-operation checks from QCPU. Their latencies are excluded. The tests exercise the pipeline with temporary data only. This preparation leaves the live adapter, calibration, acquisition and interpretation for an approved session.
