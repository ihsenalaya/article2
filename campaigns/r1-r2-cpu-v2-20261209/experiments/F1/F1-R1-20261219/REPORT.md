# Why does audit observation cost more than an execution check?

**RuntimeGuard · RQ5 · reviewer R2.13 · B6 · F1-R1-20261219**

In this experiment, enabling event construction and submission accounted for the largest measured CPU increment. With the original generator, enabling emission added **35.968 µs** per attempted launch. With inherited streams it added **24.040 µs**. Across all three increments together, inheriting the standard streams reduced audit overhead by **12.135 µs** per launch (95% interval **7.480 to 16.485**). This estimate applies to one eight-vCPU worker and the audit path described below.

## What the two historical numbers measure

The [replay of the submitted data](HISTORY.md) recovers a change from 397.169 to 472.862 µs of CPU time per launch in F1. Enabling tracking of the Pod added **75.694 µs** [73.947, 77.309] relative to an untracked cgroup with the tracepoints already present. A launch involves execution, file operations and delivery of events to a ring buffer. F5 measured **11.312 µs** [6.872, 15.924] for a different intervention, comparing full authorization with the execution BPF-LSM link detached. Subtracting these estimates would mix two baselines. F5 contributes no term to the decomposition.

The two historical [F3 event counts](history/replay/f3-counts.csv), 95,008 and 55,011 for 5,000 launches each, motivated the comparison of stream handling. Those collections used different builds and a broader event population. They cannot establish a CPU cost per event. The current experiment pairs both variants on one worker and observes the paths and processes directly.

## Measured increments in the new series

Each entry gives a mean CPU difference in µs per attempt with a pointwise 95% bootstrap interval. Each variant has its own C0. The order of *enabling* features defines the contrasts. The order of *running* the eight conditions varies by block.

| Increment | Original streams | Inherited streams |
| --- | ---: | ---: |
| Execution path and rule evaluation, C1 − C0 | 0.448 [−2.501, 3.351] | −0.353 [−3.950, 2.911] |
| Associated call processing, C2 − C1 | 0.448 [−3.389, 4.172] | 1.043 [−1.762, 3.864] |
| Event construction, reservation and submission, C3 − C2 | 35.968 [33.164, 38.765] | 24.040 [20.697, 27.207] |
| **Total, C3 − C0** | **36.865 [34.120, 39.715]** | **24.729 [20.678, 28.541]** |

![CPU contrasts for original and inherited streams with 95% bootstrap intervals](results/summary.svg)

[Print figure](results/summary.pdf) · [CPU and elapsed-time tables](results/tables.md) · [Condition means](results/cells.csv) · [Contrasts](results/estimates.csv) · [Block data](results/blocks.csv)

The intervals for both early increments include zero in both variants. Their directions remain unresolved. The emission increment includes any interactions with previously enabled processing. The increments add exactly to each new total before rounding in all 60 block-by-variant comparisons. The historical 75.694 µs remains a separate observation. Changes in worker size, executable environment, isolation and observer implementation prevent attributing the difference across studies to one factor.

The original generator averaged 318.219 µs in C0 and 355.084 µs in C3. The inherited variant averaged 306.149 and 330.878 µs. Because the C0 costs already differ, the stream effect compares **each variant's change from its own baseline**. The resulting 12.135 µs difference is 32.92% of the original variant's mean overhead, using unrounded means. The paired effect was positive in 26 blocks and negative in blocks 7, 11, 17 and 21. Block 30 had a negative inherited total of −8.7325 µs. All observations remain in the analysis.

Elapsed time increased by 34.650 µs [31.568, 37.876] with original streams and 21.591 µs [17.583, 25.465] with inherited streams. The paired reduction was 13.059 µs [8.196, 17.740]. These are batch averages. Individual latency percentiles cannot be recovered.

## What generated the events?

The [primary C3 traces](results/attribution.csv) cover 60,000 launches per variant. Each of the 30 original C3 batches had 6,000 generator opens of `/dev/null` for 2,000 launches. The inherited variant had none. The [event reader](attribution.py) matches the thread group ID to the generator PID or the list of child PIDs in the same cgroup and measurement. This is a supplemental descriptive analysis of the retained events.

| In-loop record and process | Original | Inherited |
| --- | ---: | ---: |
| Child execution of `/bin/true` | 60,000 | 60,000 |
| Child access to `/etc/ld.so.cache` | 60,000 | 60,000 |
| Child access to `/lib/x86_64-linux-gnu/libc.so.6` | 60,000 | 60,000 |
| Generator access to `/dev/null` | 180,000 | 0 |
| **All in-loop events** | **360,000** | **180,000** |
| **Mean events per launch** | **6** | **3** |

The [counters](results/controls.csv) reconcile 540,360 generated records with 540,360 emitted and read records, zero drops and 120,000 in-loop executions. Each C3 invocation also had five records before and one after its timed loop. These 360 records remain available. One pre-loop file record per invocation has an empty path in the raw bytes. We leave its path unidentified. C0 through C2 produced no events as designed. The additional openings explain the entire observed in-loop count difference for this observer. Their individual CPU cost is not identifiable from a batch contrast.

## Separate kernel profile

The [eight profiling measurements](results/profile.csv) followed the randomized series. The [program records](results/kernel.csv) give all 32 per-program differences for `phase=profile`. The table below reports the full invocation boundaries, including launch and teardown. Each entry gives **workload calls / node-wide run count / node-wide runtime in ns**. The first count uses a separate cgroup-filtered counter. Each program ran under its own recorded ID.

| Streams | Mode | trace_execve | trace_openat | trace_connect |
| --- | --- | ---: | ---: | ---: |
| Original | C0 | 2,001 / 2,001 / 496,859 | 10,005 / 10,038 / 889,538 | 0 / 0 / 0 |
| Original | C1 | 2,001 / 2,001 / 1,184,518 | 10,005 / 10,006 / 885,017 | 0 / 0 / 0 |
| Original | C2 | 2,001 / 2,013 / 1,207,546 | 10,005 / 10,392 / 1,841,532 | 0 / 5 / 3,061 |
| Original | C3 | 2,001 / 2,001 / 18,026,535 | 10,005 / 10,057 / 38,720,311 | 0 / 0 / 0 |
| Inherited | C0 | 2,001 / 2,001 / 514,528 | 4,005 / 4,011 / 544,297 | 0 / 0 / 0 |
| Inherited | C1 | 2,001 / 2,001 / 1,247,802 | 4,005 / 4,009 / 532,729 | 0 / 5 / 3,631 |
| Inherited | C2 | 2,001 / 2,001 / 1,189,412 | 4,005 / 4,247 / 1,037,802 | 0 / 0 / 0 |
| Inherited | C3 | 2,001 / 2,001 / 17,734,422 | 4,005 / 4,325 / 18,432,658 | 0 / 0 / 0 |

All eight `trace_open` rows have three observed zeros. The file activity here used `openat`. The program-wide counts include 1,045 additional `openat`, 12 additional `execve` and 10 additional `connect` calls across the eight windows. The statistics carry their own collection cost. They provide one diagnostic observation per condition and cannot be added to primary CPU totals or assigned entirely to this workload. The earlier diagnostic calibration also appears in the CSV under its own phase.

## Design, accounting and scope

- **Environment.** The [admission snapshot](sessions/20261219T015036Z-solo/preflight.json) records worker A, Intel Xeon 6973P-C, CPUs 0–7, Linux 6.8.0-1064-azure, kubelet v1.30.14 and containerd 2.2.1. All measurements used one boot of the existing Azure Standard_D8s_v7. The unprivileged [generator](generator/GENERATOR.md) launched the host's `/bin/true` sequentially in a fresh cgroup v2 per batch. Original leaves Go child streams unspecified. Inherited passes all three parent descriptors. The [build manifest](build.json) pins the same generator and observer binaries throughout.
- **Intervention.** The installed agent, policies and three baseline LSM hooks stayed in place. A [standalone observer](observer/main.go) implements the [four audit tracepoints](observer/bpf/agent.bpf.c) with private configuration and empty rule maps. C0 misses the cgroup lookup. C1 processes execution alone. C2 also processes associated operations. C3 adds the event path and a 1 MiB ring. The [replay](verify.py) checks program and map IDs, the configurations before and after each command, cleanup, child identities, records and counters. The [implementation notes](REPRODUCE.md) document differences from the deployed object. This tests incremental observation in isolation. It provides no estimate of full agent CPU, enforcement, Pod lifecycle, evidence signing or end-to-end application cost.
- **Design.** The [order](roster.csv) uses seed 2026121901. Each of 30 randomized blocks has eight [measurements](results/trials.csv) of 2,000 attempts. All 480,000 attempts completed with zero errors. Two startup holds occurred before any measurements. The [acquisition log](ACQUISITION.md) accounts for all 33 [archives](results/archives.csv), including the pilot, diagnostic and profile outside primary inference. No primary block required replacement. The [closure record](results/closure.json) lists no missing measurements.
- **Timing.** We sum user and system deltas from `getrusage` for the process and its waited children and divide by 2,000. The separate elapsed measure uses two worker-local `CLOCK_MONOTONIC` reads. The pilot ran the [private QCPU checks](TIMING.md) before, during and after each block. The [primary clock records](results/clocks.csv) show 2,160 exchanges in 90 bursts, no timeouts, 715 exchanges wholly within measured worker windows and at least one such exchange per block. The largest selected offset interval was 0.611301 ms wide. This bounds the offset for that diagnostic exchange under the stated assumptions. No time difference across hosts enters the estimates.
- **Uncertainty.** The [analysis](f1_analysis.py) resamples 30 complete blocks with replacement 10,000 times using seed 20261219. The same indices apply to both variants and every contrast. The [percentile limits](FIGURE.md) use linear interpolation at 2.5% and 97.5%. These intervals describe variation among blocks in this session. They do not measure variation across machines. The two generator variants share an environment, so their overhead difference is computed within each block before averaging.
- **Reproduction.** Follow the [offline procedure](REPRODUCE.md) and check the [manifest](SHA256SUMS). The [power ledger](sessions/20261219T015036Z-solo/power.jsonl) confirms release of the three active machines. Worker B stayed deallocated. External review is pending.
