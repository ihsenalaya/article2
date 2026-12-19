# D1 and E4-ID functional follow-up after ledger maintenance

**Registered on 19 December 2026 before enrollment.** This follow-up compares the observations with the [diagnosed capacity incident](README.md) at commit `2d618a42c5c7782479bdd8fcf7b2e1b0a8cf5cc6`. The intervention was maintenance of expired lab entries. No controller, manager or node agent changes are planned. The original measurements, errors and denominators remain in their original studies.

| Series | Group | Study pairs | Separate calibration | Decision records budgeted |
| --- | --- | ---: | ---: | ---: |
| [D1](D1/roster.csv) | Same worker replacement A to A | 10 | One A to B pair for the D1 series | 20 plus 2 for calibration |
| D1 | Cross-worker replacement A to B | 10 | Shared with preceding row | 20 |
| [E4-ID](E4/roster.csv) | Restart within a Pod on A | 20 | One restart pair | 21 |
| E4-ID | Replacement from A to B | 20 | One replacement pair | 42 |

## Scope and order

1. D1 repeats the positive RuntimeGuard arm of the [D1 study](../D1/D1-20261219/PLAN.md). Its new 20 pairs represent two groups of ten. Both Pods in each pair receive their own ordinary placement. Each Pod is asked to read the same allowed 34-byte public marker. We test identities, reads, controller activation, membership in the applied cgroup list and signed policy linkage. No Tetragon data are enrolled here. The original Tetragon results remain historical.
2. E4-ID repeats the two complete groups affected by the earlier incident from the [identity study](../E4/E4-ID-20261219/PLAN.md), including the positions with positive results. The other two groups are outside this follow-up. The 20 restarts use the existing pilot, control plane and worker A. The 20 moves use both workers. The original worker counts, batch sizes, workloads and endpoints are retained. The restart group uses one decision per Pod. Replacements receive a fresh placement for each state.

All sessions are sequential and use the exclusive CPU reservation. The same worker and cluster history are shared. Results are descriptive. Neither study measures denied operations, startup protection or relative protection. A before and after difference would be consistent with a capacity effect and cannot establish causality.

## Admission and evidence

Before enrollment verify Azure inventory, current worker boot and running agent identities against the runtime, baseline images, clocks and the available decision ledger space. Require a conservative 1,024 bytes per additional decision and 65,536 bytes of margin. Recheck capacity before each batch. The initial budget is 42 IDs in D1 and 63 IDs in each E4-ID session. No run mutates storage solely to recover capacity.

Use one separate positive calibration per protocol group as listed above. D1 requires identity change, two allowed reads, signatures, verified active policies and complete linkage. Each E4-ID calibration must satisfy lifecycle, signature and linkage checks. Stop if a calibration fails. Do not select favorable reports or proceed under a descriptive exception. Record every attempt and retain the first structurally eligible observation following the original settling period. The source definitions of linkage and the separate container attribution indicator are unchanged. Report the verified policy state at both observations and the number of specific size-limit messages. The controller reason label alone does not demonstrate a replay.

The preregistered counts are 20 D1 and 40 E4-ID study pairs. Report 40 and 80 states respectively. Keep the three calibration pairs, historical observations and any technical interruptions outside these counts. Only incomplete technical acquisitions are eligible for a separately identified repeat. Neither adverse measurements nor incomplete linkage justify a repeat. A report that names a different container remains in the denominator. The D1 report is sampled before its allowed read.

Retain raw positive observations, private issuance archives outside Git, QCPU receipts at admission, before, during and after each batch, and at closure. Verify cleanup and Azure deallocation. Each collector records the last published revision and file hashes before starting a batch. Public evidence excludes private ledger contents. A later analysis will report results separately by study, endpoint and group.

## Readmission after the disk interruption

The first D1 calibration on 19 December passed, including cleanup of its test namespace. Low local disk space stopped the session before enrollment. Its observations and the subsequent power recovery are retained in the interrupted-session archive, outside all study counts. The new D1 reservation starts from the original roster, rechecks the full baseline and repeats calibration before either study batch. Only files left by that prior calibration with matching ownership, paths and SHA-256 values may be cleaned up on readmission. No endpoint or study sample size changes. The interrupted calibration used two additional decision records.
