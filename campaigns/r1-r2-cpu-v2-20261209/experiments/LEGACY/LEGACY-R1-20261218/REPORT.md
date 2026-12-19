# R2.12 | Did all 100 application containers run together?

**Yes, in all five new E4 deployments.** In each, 100 distinct application processes remained alive over the same prespecified 40 seconds. Every one of those 100 Pod UIDs had a valid report whose signing interval fell entirely inside those 40 seconds, under the [timing assumptions](TIMING.md). The processes were sleeping. The result establishes concurrent residence and signed evidence coverage for this workload. It gives no estimate of the throughput of 100 busy applications.

![Activation delay by population and report coverage by deployment](results/summary.svg)

[Tables and per-run counts](results/tables.md) | [Trial register](results/attempts.csv) | [UID records](results/uids.csv) | [Reproduction](REPRODUCE.md)

## What the submission could establish

The [archived E4 snapshots](BASELINE.md) contained 100 distinct reported UIDs in each of three repetitions. Only 1, 3 and 1 objects recorded nonzero behavior counts, totaling 17, 210 and 115 events. The snapshots lack a common execution timeline. They also omit both event-loss fields on all 300 objects. Historical loss and concurrent execution remain unknown. The rerun supplies new evidence for a closely specified configuration. It cannot retroactively establish the missing historical observations.

## E1 | Policy activation

Each of the four populations had five fresh deployments. At admission the worker had 107 free slots out of 110. Across E1, all 805 requested Pods reached Running and Ready, and all 805 decisions were accepted for submission. **804 policies activated.** At 100 Pods, 500 of 500 policies activated. Mean time from creation request to detection was 22.23 s with a descriptive 95% Student interval of 21.55 to 22.91 s across the five deployment means. The [stage analysis](ACTIVATION.md) gives all four populations and denominators.

In `LEGACY-E1-N050-01`, Pod 042 remained without an active policy at the 180 s deadline. The controller labelled the rejection `ReplayDetected` and recorded a concurrent update conflict on the ledger ConfigMap. This diagnostic cannot establish a replay. Six authentic report revisions failed the binding checks for that UID. The timeout remains in the denominator of 250 requests at 50 Pods. Latency summaries use observed activations only. See the [policy histories](results/policy_history.csv).

The submitted E1 series reached 85, 100 and 100 activations at 100 requests. The rerun changes the driver, signing path, observed occupancy and CPU environment. It cannot determine the cause of the historical 15 failures or quantify a speedup.

### Separate follow-up at 50 Pods

After the primary analysis, the author requested one more full 50-Pod deployment. All 50 policies activated with a mean delay of 10.917 s. The new Pod 042 had a different UID and an activation delay of 9.490 s. The primary figure and tables above retain the initial failure. The [supplement](FOLLOWUP.md) explains the separate Kubernetes readiness counts, and the [six-run comparison](results/followup/all_at_50.csv) includes both outcomes.

## E4 | Which UIDs were covered?

An application required a matching [worker process and container lifetime](WORKER.md) throughout the hold. A report required a matching trial, Pod identity, policy binding and [verification checks](LEGACY_VERIFY.md). Multiple revisions for one UID count once in coverage. A positive report additionally requires an authorized and compliant verdict. The last two columns below describe the final snapshot, which can retain activity from earlier in the deployment.

| Run | Running throughout | Valid in trial | Running and valid in hold | Positive in hold | Snapshot violations | Snapshot events |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 100 | 100 | 99 | 1 | 3 |
| 2 | 100 | 100 | 100 | 94 | 6 | 102 |
| 3 | 100 | 100 | 100 | 96 | 4 | 113 |
| 4 | 100 | 100 | 100 | 94 | 6 | 131 |
| 5 | 100 | 100 | 100 | 98 | 2 | 52 |

All **923 signed revisions** across the five trials passed verification. Of these, 591 had signing bounds wholly inside the hold, 28 overlapped a boundary and 304 were outside. Counting only the 591 definite revisions still covers all 500 UIDs. Of those UIDs, 481 had an authorized and compliant revision inside. The other 19 had an authorized violation in the final [signed snapshot](results/signed_snapshot.csv). A violation is a signed audit finding. The application process continued running. The agent ran in audit mode and labelled evidence as simulated.

[Direct node counters](results/deployments.csv) recorded 401 events generated, 401 emitted and zero drops across the five broader E4 observation intervals. During each of the five holds the changes for all three counters were zero. These are nested intervals. The node readings span all observed activity and cannot attribute events to a particular process. Silence during the hold explains why event volume alone cannot measure simultaneous execution. These data do not test loss under sustained traffic.

## Timing, equipment and limits

The private Azure pilot measured E1 with its monotonic clock. Worker A supplied the local monotonic execution windows. The [December 9 probe](probe_private_clocks.py) and [replay](replay_private_clocks.py) yielded 3,000 complete exchanges in 125 bursts across the 25 formal deployments. The widest selected offset bracket was 0.459 ms. Signed issue times have whole-second resolution. After the clock margins and causal checks, the widest [individual signing interval](results/e4_reports.csv) was 1.251 s. The additional 50 ms timing allowances assume bounded unobserved variation between samples. These measurements do not guarantee absolute clock accuracy.

The existing Standard_D8s_v7 exposed eight CPUs to Kubernetes. User processes ran on logical CPUs 0 and 1, two SMT siblings. Kernel and interrupt processing could use the other CPUs. The experiment cannot establish capacity on a native two-vCPU VM. The [image digests](images.json) correspond to the [QCPU software baseline](https://github.com/ihsenalaya/article2/tree/1da5ef67c206fa003764fdded601aa2b0839d746). Each application ran `sleep 3600`. The [statistical unit](STATS.md) is a deployment on this worker. Five repetitions per condition support descriptive comparisons.

## Completeness and release

All [25 planned positions](roster.csv) have unique closed attempts covering 1,305 requested Pods. Three four-Pod calibrations are archived separately. The [first failed the CPU check](CALIBRATION.md). The two subsequent calibrations passed after confinement was extended to the Azure management group. The ledger admission pause between E4 runs 2 and 3 occurred before any third-run request. No formal run was interrupted or replaced. The [closure record](results/closure.json) lists no missing position.

The [reservation records](results/reservations.csv) retain the failed initial mask restoration, subsequent recovery and three confirmed releases. The final session restored the original agent template and all five effective CPU lists to 0 through 7. The private pilot, control plane and worker A were deallocated. Worker B stayed deallocated. The estimate for the three reservations is USD 1.04 at the logged compute rate. This estimate excludes persistent infrastructure costs.
