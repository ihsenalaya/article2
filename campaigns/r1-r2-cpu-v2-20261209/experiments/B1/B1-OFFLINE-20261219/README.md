# B1 | Offline reconciliation of the extra file opens

**All four historical runs have 26 more file-open observations than target attempts. The original source of those 26 counts cannot be identified from the retained data.** The nine later controls isolate an effect of the workload trigger in a different setup. The eight extra counts in that setup cannot be used to adjust the historical observations.

[Reference plan](PLAN.md) · [40-cell index](results/plan40.csv) · [All 46 attempts](results/attempts.csv) · [Nine controls](results/attribution.csv) · [PDF](results/attribution.pdf) · [Inputs](results/inputs.csv) · [Reproduction](REPRODUCE.md)

![Counts for the original runs and the three Series C controls](results/attribution.svg)

## What is complete

The [archived Series C report](../B1-R2-20261218-C/README.md) contains 45 accepted positions from 46 attempts. This review reconciled all 30 rate positions, six mixed positions and nine attribution positions to the frozen roster and the acquisition ledger. The five calibration slots are separate. At B1-029 the three reports recorded policy generations 1, 2 and 2. B1-029-r2 recorded 2, 2 and 2. Both attempts remain visible and only the latter counts. This audit assigns no new trial credit.

The original plan had 40 rate positions. Eighteen match the nominal rate and repetition number in the revised series. The [crosswalk](PLAN.md) explains the 22 other cells. The review does not pool these two designs, add the historical measurements to the revised series or reinterpret calibration as formal measurement.

## The four historical runs

| Requested rate per second | Target attempts | Evidence count | Excess | Final node counter |
| ---: | ---: | ---: | ---: | --- |
| 100 | 1,000 | 1,026 | +26 | Missing |
| 1,000 | 10,000 | 10,026 | +26 | Missing |
| 5,000 | 49,999 | 50,025 | +26 | Missing |
| 10,000 | 99,995 | 100,021 | +26 | Missing |

The [historical table](results/historical_runs.csv) preserves the archived sign convention. Its gap is attempts minus evidence, or −26. Dividing by attempts yields a negative ratio that cannot be interpreted as a fraction of events lost. The published summary shows a zero node counter. In the raw records, only the starting value is zero. The final value and change are both null, so none of the four loss fractions can be recovered. Eleven [discarded historical rows](results/excluded_history.csv) are inventoried separately.

The [B2 baseline](results/baseline_context.csv) also mentions 26 file opens alongside two executions. Four rows cite the same baseline counts. This is a separate workload. It cannot supply the missing event trace of a B1 run. The [local validation](results/local_summary.csv) used WSL and attempted 100 target opens. Four off-target calls preceded the first target call, three successful and one returning ENOENT. [All 104 calls](results/local_opens.csv) are retained. The local observation establishes the order of those calls only.

## What the nine controls show

Each cell below has three distinct Pod identities. Each count is per Pod. All three repetitions agree in the displayed columns.

| Control | Trigger | Generator target attempts | Final Pod count | Trace records for generator | Other trace records |
| --- | --- | ---: | ---: | ---: | ---: |
| A1 | Inside Pod | 0 | 8 | 0 | 19 |
| A2 | Inside Pod | 1,000 | 1,008 | 1,000 | 19 |
| A3 | Host | 1,000 | 1,000 | 1,000 | 0 |

A1 had 1,000 loop iterations and no target configured. A2 and A3 had the same target count. Changing the trigger from inside the Pod to the host was associated with eight fewer counts in the final Pod report. The six in-Pod triggers each had 18 trace rows attributed to the runtime initializer and one to the trigger process. The [per-thread table](results/threads.csv) retains the associated process and thread IDs and syscall names. No one-to-one mapping between the 19 calls and eight counts is assumed.

The replay checked **6,114 kernel trace rows** against the recorded Pod UID and container ID. These rows identify process, cgroup, syscall and time. They omit the pathname and return value of each call. The generator count is classified using the configured workload, command receipt and thread identity. In the archived tables, “off target” for trace rows means outside the generator. The term does not imply a verified pathname for each row.

The counter is cumulative. In B1-034 the intermediate report gives 0 and the final one gives 8. We use the final report for each control. Node-wide counts are kept separate from Pod counts. In B1-042 the node increment was 1,018 against 1,019 Pod trace rows. In the three A3 controls the node increment exceeded the Pod trace count by 11, 11 and 12. The scopes and observation intervals differ. These residuals have no definitive attribution. The field `trace_span_ns` spans the first and last recorded syscall, not the capture duration.

## Interpretation for R2.10

The original B1 excess is reproducible as an arithmetic difference. Its attribution remains unresolved. The later controls show that incidental activity associated with the trigger can change the Pod count even when the target workload is fixed. We report the three sources separately and apply no fixed subtraction. The offline review verifies the accounting and attribution records specified above. The original study remains the source for its performance and verdict results.
