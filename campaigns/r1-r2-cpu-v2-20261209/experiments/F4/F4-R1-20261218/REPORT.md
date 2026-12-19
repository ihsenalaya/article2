# F4 | Cost of audit tracking during concurrent execution

**19 December 2026 UTC · R2.7 §3 · F4-R1-20261218**

All [48 trials](results/metrics/trials.csv) completed the planned workload. Each of the 24 within-block comparisons found a higher CPU cost per attempt and a lower achieved rate with Pod tracking enabled. At eight concurrent launches, tracking reduced mean throughput by **9.35% with eight logical CPUs accessible** and **20.28% with two accessible**. The CPU cost per attempted launch rose by 3.72% and 11.00%, respectively. These comparisons isolate a change in tracking condition under the measured audit configuration. They do not measure enforcement efficacy, the entire agent's CPU bill or a native two-vCPU Azure size.

[Figure](results/summary.svg) · [Trial data](results/metrics/trials.csv) · [Cell counts and dispersion](results/cells.csv) · [All paired contrasts](results/metrics/paired.csv) · [Raw archives](results/archives.csv) · [Reproduction](REPRODUCE.md)

![Individual trials, arithmetic means and paired differences with descriptive intervals](results/summary.svg)

## How to read the measurements

On worker A, a Standard_D8s_v7, the experiment varied the effective affinity of user-space tasks between CPUs 0–1 (SMT siblings) and CPUs 0–7. All eight logical CPUs stayed online for the kernel and Kubernetes. The pilot and control plane ran on separate VMs. The worker used Linux 6.8.0-1064-azure, kubelet v1.30.14 and containerd 2.2.1. The [preflight](preflight.json) pins the actual BusyBox-based generator image ending in `704203`, the executable and the QCPU agent and manager. The earlier reference image in [images.json](images.json) is part of the build history. The [software revision](https://github.com/ihsenalaya/article2/tree/1da5ef67c206fa003764fdded601aa2b0839d746) is common to both conditions.

A fresh Pod ran one invocation of `/perf-workload --op=exec --n=1500 --concurrency=C`. Each of C workers launched `/bin/true` 1,500 times. ON enrolled the Pod under a default-deny audit policy. OFF left it untracked. Agent and hooks remained installed throughout. Go measured elapsed time with a local monotonic clock. CPU time combines user and system time of the generator and its reaped children over **one shared interval**. The numerator excludes the separate user-space agent. CPU cost divides this time by all attempts. The rate divides completions by elapsed seconds. The 35 s ON report wait and the Pod lifecycle are outside the generator timer. See the [accounting rules](METRICS.md) and [acquisition controls](QUALIFICATION.md).

Each row below compares three ON and three OFF trials. Each condition contains 4,500 × C attempts, all successful. The 16 cells total 270,000 attempts, 270,000 completions and zero errors. Values are arithmetic means of trials. Percentage changes use the unrounded OFF mean as denominator.

| Accessible CPUs | C | CPU OFF (µs) | CPU ON (µs) | Rate OFF (/s) | Rate ON (/s) | Rate change |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 1 | 425.82 | 498.80 | 2,380 | 2,014 | −15.4% |
| 2 | 2 | 514.40 | 568.56 | 3,379 | 2,779 | −17.8% |
| 2 | 4 | 511.04 | 568.01 | 3,550 | 2,872 | −19.1% |
| 2 | 8 | 512.81 | 569.22 | 3,618 | 2,885 | −20.3% |
| 8 | 1 | 460.43 | 493.80 | 2,209 | 2,076 | −6.0% |
| 8 | 2 | 480.87 | 532.55 | 4,208 | 3,823 | −9.1% |
| 8 | 4 | 516.70 | 569.08 | 7,870 | 7,120 | −9.5% |
| 8 | 8 | 615.71 | 638.63 | 10,967 | 9,941 | −9.4% |

## Tracking and available CPU capacity

The [paired analysis](results/metrics/paired.csv) subtracts within each block at fixed concurrency and either fixed affinity or fixed tracking state. Each interval uses the three block differences, their sample standard deviation and Student's t with two degrees of freedom. The intervals are descriptive. The independent repetition count per cell is three. The 270,000 launches are nested within these trials. There is one host, one generator and no adjustment for multiple comparisons.

At C = 8, the ON minus OFF difference with eight accessible CPUs was +22.91 µs per attempt (95% interval +14.94 to +30.89) and −1,025.69 completions/s (−1,389.45 to −661.93). With two accessible CPUs it was +56.41 µs (+44.91 to +67.91) and −733.75 completions/s (−851.32 to −616.17). The larger relative reduction on the narrower profile accompanies a smaller absolute difference.

At the same C = 8, increasing affinity from two to eight CPUs multiplied mean throughput by 3.45 with tracking and 3.03 without it. The respective differences were +7,056 completions/s (+6,439 to +7,674) and +7,348 (+7,080 to +7,616). CPU time per attempted launch also rose by 69.40 µs with tracking and 102.90 µs without it. At C = 1 the tracked throughput difference was only +63/s (−17 to +142), and the untracked difference was −172/s (−293 to −50). A single multiplier for all concurrency levels would misrepresent these observations.

All 24 ON/OFF pairs share a worker boot within the pair. A restart in block 2 separated six of the 24 comparisons between affinity profiles, at C = 2, 4 and 8. The [supplementary same-boot analysis](results/sensitivity.csv) retains blocks 1 and 3 for those comparisons and all blocks at C = 1. At C = 8 the tracked throughput gain remains +7,171/s, with +7,409/s untracked. At C = 4 the small CPU difference changes sign in both conditions, from +1.07 to −8.55 µs tracked and from +5.67 to −6.76 µs untracked. The data do not establish its direction. All prespecified estimates retain all three blocks.

## Audit evidence and timing

- [Worker controls](results/controls.csv) show 2,160,264 generated and equally many emitted events across the formal invocation brackets. Every measured drop delta and accounting residual was zero. These counters span node-wide samples. They cannot establish completeness for each individual operation. Thread scans during invocation took 20.92–96.37 ms. The scan and the private clock probes may compete with the workload. Their overhead is included to the extent that it affects the measured workload.
- Each of 24 tracked Pods had a valid signed snapshot. All 27 [observed revisions](results/reports.csv) passed verification, with authorized placement and an audit violation. None was both authorized and compliant. Each final snapshot counted one more `execDenied` than the generator's attempt count. The cumulative audit counter covers a wider scope. It cannot be used to count failed launches. No command failed and the agent ran in audit mode throughout. No report was expected or observed for the 24 untracked Pods.
- QCPU [aggregates applied cgroups and records a representative ID](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/ebpf-agent/cmd/agent/main.go#L1040-L1090). In 10 of 27 revisions that ID differs from the workload leaf. Both IDs are members of the Pod's applied set. Replay checks policy membership and the live maps before, during and after the invocation. It never sums successive cumulative revisions. The agent retained a revoked configuration for each tracked dead cgroup. The worker separately confirmed the disappearance of its live binding.
- The [9 December private probes](TIMING.md) produced 4,608 complete [exchanges](results/clocks.csv) in 192 bursts across the 48 trials. Every invocation contained at least 23 worker-side exchanges. There were 1,150 in total and 1,145 with the whole exchange inside the outer invocation. The widest selected offset bracket was 0.588 ms. The 50 ms guard in each direction and the report timestamp granularity remain material. The widest of 1,637 [projected pilot-event intervals](results/events.csv) was 100.710 ms rounded up. The widest signed-report interval was 1,150.092 ms rounded up. These cross-machine intervals apply to observations and signatures. The throughput calculation uses the generator's own timer. We cannot assign a signature to an individual launch with this precision.

## Completeness and release

The [ledger](results/attempts.csv) has 58 different Pod UIDs. It includes 48 accepted trials, eight accepted calibration controls outside the analysis, one excluded calibration with missing API list versions and one excluded formal acquisition with an incomplete cleanup observation. The [calibration record](CALIBRATION.md) documents both technical failures. After the controller archived a delayed report, four new controls passed. Slot `F4-B2-P8-ON-C1` was repeated with [a fresh UID](receipts/slot-F4-B2-P8-ON-C1-95a2260dd58f/receipt.json). The [original exclusion](receipts/slot-F4-B2-P8-ON-C1-ed9566e10063/exclusion.json) stands. No unfavorable measurement justified a repeat. The [archive index](results/archives.csv) records the later absence check separately. [Closure](results/closure.json) lists no missing position. The [historical series](HISTORY.md) retains all 24 original throughputs. The 18 overlapping CPU estimates, including 4.35 ms per operation, and their dependent comparisons remain withdrawn.

All three [reservations](results/reservations.csv) ended with restoration and Azure deallocation checks. Worker B stayed deallocated. The reserved compute estimate is USD 1.24 for 4,230 seconds at USD 1.059/h for the three participating VMs. This excludes persistent resources and is an estimate based on reservation time. The [publication record](publication.csv) lists verified checkpoints through the preceding commit. The final package is pinned by its Git commit and [file digests](SHA256SUMS).
