# D1 and E4-ID after decision ledger maintenance

**19 December 2026 · Functional follow-up on the existing Azure CPU bench**

All 60 registered pairs were observed. Both states in every pair had an active, verified policy and a signed report linked to that policy. None of the 120 policy snapshots showed the ConfigMap size error. A different question remains for attribution. The signed report named the measured container's own cgroup in 56 of 120 states and in both states of 17 of 60 pairs.

[Study plan](PLAN.md) · [Cohort comparison](summary.csv) · [Capacity checks](capacity_audit.csv) · [Offline verification](REPRODUCE.md)

## Comparison with the incident

A pair is linked when both signed worker reports satisfy the study's identity, placement and policy checks. A state is a single observation before or after a lifecycle change. The two columns for each endpoint use distinct original and follow-up observations. A group was repeated in full, including its previously successful positions.

| Group | Linked pairs, original | Linked pairs, follow-up | Active states, original | Active states, follow-up | Size errors, original | Size errors, follow-up |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| D1 recreation on A | 0/10 | 10/10 | 0/20 | 20/20 | 20 | 0 |
| D1 replacement on B | 0/10 | 10/10 | 0/20 | 20/20 | 20 | 0 |
| E4-ID restart on A | 13/20 | 20/20 | 26/40 | 40/40 | 14 | 0 |
| E4-ID replacement on B | 0/20 | 20/20 | 0/40 | 40/40 | 40 | 0 |

**D1.** All 20 pairs changed Pod identity, container identity and cgroup as expected. All 40 authorized reads returned the expected 34 bytes, as they had in the original RuntimeGuard arm. The change concerns policy activation and signed linkage. The report was sampled before the read. The original Tetragon arm was not repeated. The results address the functional subset of R2.7. Protection at startup and a comparative claim about denied operations remain outside the evidence.

**E4-ID.** All 20 restarts preserved the Pod and changed its workload container. Each of the 20 replacements received a new identity and placement on worker B. The two groups together had 13/40 linked pairs originally and 40/40 in the follow-up. The [original four-group study](../E4/E4-ID-20261219/REPORT.md) retains its 53/80 result. Combining new and historical observations into an 80/80 claim would mix runs.

| Public evidence | Repetition chart | Pair records | State records | Final counts |
| --- | --- | --- | --- | --- |
| [D1](D1/README.md) | [PDF](D1/results/summary.pdf) | [20 pairs](D1/results/pairs.csv) | [40 states](D1/results/states.csv) | [D1 closure](D1/results/closure.json) |
| [E4-ID](E4/README.md) | [PDF](E4/results/summary.pdf) | [40 pairs](E4/results/pairs.csv) | [80 study states plus calibration](E4/results/states.csv) | [E4-ID closure](E4/results/closure.json) |

## What the signatures identify

The [D1 attribution audit](../../review/D1/D1-ATTRIBUTION-20261219/README.md) traces all 40 states. In D1, 23 signed identifiers match the measured workload. The [other 17](../../review/D1/D1-ATTRIBUTION-20261219/other-listed.csv) name the other applied cgroup. The additional archived observations contain no direct match for these 17 states.

Every follow-up state had a valid worker signature, and its policy's applied list included the measured container cgroup. The signed report also contains a single cgroup field. Those two measures need separate denominators.

| Group | Named directly, original states | Named directly, follow-up states | Both named, original pairs | Both named, follow-up pairs |
| --- | ---: | ---: | ---: | ---: |
| D1 recreation on A | 11/20 | 9/20 | 2/10 | 3/10 |
| D1 replacement on B | 14/20 | 14/20 | 5/10 | 5/10 |
| E4-ID restart on A | 20/40 | 16/40 | 7/20 | 5/20 |
| E4-ID replacement on B | 21/40 | 17/40 | 5/20 | 4/20 |

Across the four groups, each of the 120 original and 120 new states contained two applied cgroup IDs. The signed field matched the first listed ID in every observed state. This agrees with the [agent source at the reference revision](https://github.com/ihsenalaya/article2/blob/3d07a7c6ec9a44d3c895ec7f1d6b75cce1af7fe6/ebpf-agent/cmd/agent/main.go#L1235-L1237). It describes the observed order and does not establish a general ordering guarantee. The maintenance did not produce universal direct attribution.

## Capacity, timing and custody

- A [verified private backup and retirement of expired lab entries](README.md) increased free capacity from 88 to 819,931 bytes. The controller, agent and ledger format were unchanged. All study admission checks passed. The final pre-batch check recorded 798,060 free bytes for a required 106,496. It was taken before the last 40 decisions. The ledger remains bounded.
- The [first D1 calibration](D1/interrupted/README.md) passed before a local disk interruption. Its test namespace was cleared. Normal session closure was interrupted. The four deallocations were independently confirmed and the reservation was closed. The next session verified and removed only the prior calibration's staging files. No study position had started. A new D1 calibration and two E4-ID calibrations passed and are excluded from the study counts. No study position was repeated or left empty.
- The private-network pilot recorded 528 exchanges in the completed D1 reservation and 576 in E4-ID. The widest selected monotonic offset intervals were 311,681 ns and 335,382 ns respectively. See [D1 clocks](D1/results/clocks.csv) and [E4-ID clocks](E4/results/clocks.csv) for each lower and upper bound. These are sample-specific clock observations. Pairing uses recorded identities and local monotonic ordering. No cross-host activation latency is inferred.
- The public replay verified all 120 worker signatures. A separate offline check of the private placement archives verified 40 D1 and 60 E4-ID study issuances. A restart reuses the first placement. The raw study observations, acquisition logs and signed worker reports are published. The ledger backup and private placement records remain outside Git.
- Each completed session verified restoration and deallocation. The [last power receipt](E4/sessions/20261219T115646Z-split/power.jsonl) confirms all four VM roles deallocated and no pending reservation.

The disappearance of explicit size errors alongside successful linkage is consistent with the capacity intervention. These are descriptive repeats on a shared cluster, with no randomized comparison. They cannot isolate the cause or establish durability under future ledger growth.
