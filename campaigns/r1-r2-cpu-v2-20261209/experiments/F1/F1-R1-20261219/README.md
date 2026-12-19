# F1 | CPU cost of audit observation per execution

**R2.13 · B6 · F1-R1-20261219 · registered on 19 December 2026**

**Complete.** All 30 paired blocks passed, with 480,000 successful executions in 240 measurements. Inheriting standard streams reduced mean audit CPU overhead by **12.135 µs per launch** (95% block bootstrap interval 7.480 to 16.485 µs) on this worker. The largest increment came from enabling event emission. The comparison uses a standalone copy of the audit path. External review is pending.

[Reviewer report](REPORT.md) · [Tables](results/tables.md) · [Figure](results/summary.pdf) · [Raw archives](results/archives.csv) · [Historical comparisons](HISTORY.md) · [Replay](REPRODUCE.md) · [Acquisition and release](ACQUISITION.md) · [Checksums](SHA256SUMS)

The question is how much additional CPU time is associated with execution rule evaluation, processing the related system calls and sending events to the ring buffer. The historical F1 and F5 use different baselines. Their difference cannot identify any of these contributions. This series tests two ways of passing standard streams to a benign command. It makes no claim about enforcement.

## Registered design

The [first published plan](https://github.com/ihsenalaya/article2/blob/b611de4829132af98989471742a2524ea083c68d/campaigns/r1-r2-cpu-v2-20261209/experiments/F1/F1-R1-20261219/README.md) predates the measurements.

Use the existing Azure pilot, control plane and worker A under a single exclusive CPU reservation. Worker B stays deallocated. Run one generator at a time in a fresh cgroup v2 on worker A. Keep the existing cluster services and their policies unchanged. The additional lab observer uses only the four RuntimeGuard audit tracepoints and private per-experiment maps. The agent installed on the node stays in its baseline state. This isolates the incremental audit work without changing a deployed policy. Use the same host, kernel, workload executable and observer build throughout the primary series. The workload is the node's /bin/true in a dedicated cgroup under an unprivileged user. This tests the observation path directly. It does not reproduce the original Pod lifecycle or measure user-space agent CPU as part of the workload.

[Fixed order](roster.csv) · [Plan generator](plan.py) · [Acquisition and analysis sources](.)

One repetition is an eight-measurement block. Seed 2026121901 defines 30 permutations, each crossing original and inherited standard streams with four observation conditions. There are 2,000 attempts per measurement and 480,000 attempts in the 240 primary measurements. Timing uses process and waited-child user and system CPU from getrusage plus CLOCK_MONOTONIC elapsed time around the loop. Each primary launch is sequential. Count actual completions and errors. Keep errors, drops, large times and negative differences.

| Mode | Execution | Associated operations | Emission |
| --- | --- | --- | --- |
| C0 | Configuration lookup miss | Configuration lookup miss | None |
| C1 | Read path and evaluate rule | Configuration lookup miss | None |
| C2 | Read path and evaluate rule | Evaluate associated calls | None |
| C3 | Read path and evaluate rule | Evaluate associated calls | Build, reserve and submit to the 1 MiB ring |

Use a separate pilot, then the randomized primary series and a separate eight-condition profile. Collect the kernel's program runtimes and run counts and the workload's attributable system calls in profiling only. These extra counters would bias primary timings. Node-wide program counters include other cgroups. Preserve worker clock readings, private pilot probes, raw generator outputs and observation counts, program identities, map snapshots, events, failures, retries and release records. All paired timing operands use one host. Never subtract clocks on different machines.

A technical failure of collection, isolation, attribution or accounting invalidates the block. Retain the partial observation and diagnosis and reacquire all eight measurements under a new identifier using the same order. No repeat is permitted because of an unfavorable result. Require one accepted block per number, all planned attempts, reconciliation of the raw deltas, no duplicate attempt, and identical builds. Do not mix profiles or pilots into primary statistics. Take differences within each block, verify their additive identity, and bootstrap 10,000 whole blocks with a common resample for both variants. Use original minus inherited for the effect on total overhead. An interval containing zero leaves the direction unresolved.

The supervisor limits each reservation to 10,800 seconds including a 1,200-second exit allowance. Check the shared ledger, empty laboratory, release of all reserved VMs and the unchanged baseline. No other experiment is included.
