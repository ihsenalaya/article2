# RuntimeGuard R1/R2 CPU revision

## H100 confidential GPU · separate qualification

[Results, caveats and next gates](review/HCPU/H100-R7-20261217/README.md) · [Recorded diagnostics](experiments/HCPU/H100-R7-20261217/) · [Offline verification](protocol/H100-R7-20261217/README.md) · [Original CPU rehearsal](review/HCPU/HCPU-R1-20261217/README.md)

## S · New 120-start series

[Protocol and block boundaries](protocol/S00-R4-20261216-H/README.md) · [Trial order](protocol/S00-R4-20261216-H/slots.csv) · [Acquisition](experiments/S/S00-R4-20261216-H/README.md)

[S8 protocol](protocol/S8-R1-20261217-A/README.md) · [S8 roster](protocol/S8-R1-20261217-A/slots.csv) · [S8 acquisition](experiments/S/S8-R1-20261217-A/README.md)

[S8 continuation protocol](protocol/S8-R1-20261217-B/README.md) · [S8 continuation roster](protocol/S8-R1-20261217-B/slots.csv) · [S8 continuation acquisition](experiments/S/S8-R1-20261217-B/README.md) · [S8 complement protocol](protocol/S8-R1-20261217-C/README.md) · [S8 complement acquisition](experiments/S/S8-R1-20261217-C/README.md) · [S8 incident](experiments/S/S8-R1-20261217-A/incident.json) · [S8 result](experiments/S/S8-R1-20261217-C/README.md#result--r28-extension-series-a-units-d-01d-17-b-c-and-25-reused-starts) · [S8 independent review](review/S/S8-REVIEW-20261217-B/README.md)

## R · Revocation latency under polling and watch

[Protocol](protocol/R00-R2-20261217-A/README.md) · [Amendment 1: 48 slots instead of 240](protocol/R00-R2-20261217-A/AMENDMENT-1.md) · [Slot order](protocol/R00-R2-20261217-A/slots.csv) · [Acquisition and results](experiments/R/R00-R2-20261217-A/README.md) · [Independent review](review/R/R-REVIEW-20261217-A/README.md)

Complete at 48 slots (blocks B-01 to B-04), descriptive only: 48 of 48 evaluable, no retry, no hold. Watch with a 10 s fallback revoked in 7 to 67 ms, polling at 10 s in 5.1 to 5.4 s; first revoked evidence 15 to 24 s.

## E2 · Mixed permissions (R1.4)

[Protocol](protocol/E2-R2-20261217-A/README.md) · [Slot order](protocol/E2-R2-20261217-A/slots.csv) · [Policies and expected verdicts](protocol/E2-R2-20261217-A/policies.json) · [Acquisition and results](experiments/E2/E2-R2-20261217-A/README.md) · [Independent review](review/E2/E2-REVIEW-20261217-A/README.md)

Complete: 200 signed policies of 50 operations in 20 Pods (four blocks of five), revision build, one configuration. 10 000 of 10 000 decisions evaluable and equal to the independent evaluator: 0 undue allow, 0 wrongful deny, 0 inconclusive (exact 95 % upper limit 0.04 % of decisions, 1.83 % of policies). 55 minutes in total. Prefix, glob, range, IPv6, UDP and open-descriptor cases are not implemented by the build and are not performed.

## V22 · Coverage of file, execution and network accesses (R2.4)

Series `V22-R2-20261217-A` (protocol in `protocol/V22-R2-20261217-A/README.md`): 22 variants (direct, symbolic-link, `openat`, `openat2`, hard link, rename and bind mount for files; seven spellings and mechanisms of `execve`, `execveat`, `fexecve` and `/proc/self/fd` for programs; TCP and UDP over IPv4 and IPv6, `sendto` without `connect`, raw and packet sockets for the network) under an allow policy and a deny policy, plus a native control in each Pod. Two Pods, four repetitions per combination (the author asked for the smallest sample that answers the question). Status: complete (attempts `-A` and `-B` were stopped by a controller defect before any formal slot and hold no formal data). Result in `experiments/V22/V22-R2-20261217-C/README.md`: 176 decisions, 80 match, 72 forbidden effects (hard link, rename, bind mount, IPv6, UDP `sendto`, raw and packet sockets, and every `execve` spelling other than the exact path under a deny policy), 24 wrongful denies (other `execve` spellings under an allow policy), all 44 combinations stable.

## E3 · Updates of a signed decision during execution (R1.4)

Series `E3-R2-20261217-B` ([protocol](protocol/E3-R2-20261217-B/README.md); series A was aborted by a supervisor limit): one Pod, a client that runs witness operations (read a file, execute a program, open a connection) without a pause, and a signed decision that is replaced at 0.1, 1 and 10 times per second for 120 s, 120 s and 60 s. Measured: the delay before the operator shows the new version, before the status reports it applied and before the client sees the new decision; the share of replacements that are applied at each frequency; hybrid decisions during a switch; the verdicts of the independent verifier. Single Pod by design (the quantities are properties of the mechanism read from many events); status in [STATUS.md](STATUS.md).

## REXT · Revocation of a Pod that stays active (R2.2 cases 3 to 5)

[Protocol](protocol/REXT-R2-20261217-A/README.md) · [Amendment 1](protocol/REXT-R2-20261217-A/AMENDMENT-1.md) · [Slot order](protocol/REXT-R2-20261217-A/slots.csv) · [Acquisition and results](experiments/REXT/REXT-R2-20261217-A/README.md) · [Independent review](review/REXT/REXT-REVIEW-20261217-A/README.md)

Complete: 30 of 30 Pods evaluable (ten per case, ten blocks of three), revision build, one agent configuration, no retry. After revocation by status the kernel refused new reads, writes and IPv4 connections (20 of 20 Pods) but did not refuse reads, writes, sends and receives on descriptors opened before the revocation, a UDP datagram without connect(), or a new IPv6 connection (10 of 10 Pods each). A restarted container ran 7.1 to 8.2 s (median 7.6 s) before its first refusal (10 of 10 Pods). First refused IPv4 connection 8.5 to 9.6 s after the request. 32 minutes of lease; the first launch attempt was refused at admission and left no measurement.


### REXT-B · corrected build

[Protocol](protocol/REXT-R2-20261217-B/README.md) · [Slot order](protocol/REXT-R2-20261217-B/slots.csv) · [Source patch](protocol/REXT-R2-20261217-B/agent/revocation-hooks.patch) · [Acquisition and results](experiments/REXT/REXT-R2-20261217-B/README.md) · [Independent review](review/REXT/REXT-REVIEW-20261217-B/README.md)

Complete: 30 of 30 Pods evaluable (one try redone, both kept), corrected agent (BPF-LSM `file_permission`, `socket_sendmsg`, `socket_recvmsg`, IPv6 refused after revocation) and Pods created under the startup gate. After revocation by status, no forbidden operation succeeded: reads, writes and sends/receives on descriptors opened before, UDP without connect() and new IPv6 connections were refused (10 of 10 Pods each), new reads, writes and IPv4 connections were refused (20 of 20), and the restarted container was held before it ran in 10 of 10 Pods (a suspended start, not a refusal by the kernel). Signed revoked report collected and verified in 30 of 30 Pods. The results of A and B are never merged. 47 minutes of lease, about 0.83 USD.

### Previous series · 44 of 120 starts verified, series suspended

[Interim review](review/S/S00-R3-20261216-A3-02/README.md) · [Evidence](experiments/S/S00-R3-20261216-A3-02/README.md) · [Protocol](protocol/S00-R3-20261216-A3-02/) · [Ledger](experiments/S/S00-R3-20261216-A3-02/ledger.jsonl)

All 44 starts passed replay and cleanup. All 44,000 calls were matched. The derivative had 1,099 forbidden receipts before activation. The revision had none in 22 starts. The operator suspended acquisition before the next block due to controller clock headroom. There were no incomplete reservations. The remaining 76 positions were never started. The original boot constraint prevents pooling with a restarted worker. No other S series contributes to these counts.

### S00-R2 qualification blocked

[New attempt](experiments/S/S00-R2-20261216/README.md) · [Evidence](experiments/S/S00-R2-20261216/audit/results/summary.json) · [Review](review/S/S00-R2-20261216/README.md). Zero of 120 formal starts. The parent disappearance case was observed. The parent annotation conflict with successful retry remains unverified. Four control Pods and 38 dedicated fixtures are retained separately. The reservation ended with all four CPU VMs confirmed deallocated.

### Previous partial S series

[Q2 report](experiments/S/S00-R1-20261216-Q2/README.md) · [Data](experiments/S/S00-R1-20261216-Q2/records/) · [Figure](experiments/S/S00-R1-20261216-Q2/analysis/summary.png) · [Review](review/S/S00-R1-20261216-Q2/README.md). Of 120 planned starts, 63 executed, 62 passed all checks and 57 remain unattempted. The cleanup-only derivative had 31/32 starts with a forbidden pre-activation receipt, including S-063 on hold. The revision had 0/31 and a longer wait to exec. The [follow-up candidate](experiments/S/S00-R1-20261216-Q2/incident.md) has only offline evidence. VMs released.

### Initial S qualification

[First acquisition](experiments/S/S00-R1-20261216/README.md) · [Plan](protocol/S00-R1-20261216/README.md) · [Pilot results](experiments/S/S00-R1-20261216/analysis/pilots.csv). Premature S2 capture and archived cleanup failure. No formal starts.

## T · 16 December 2026 · Accepted by the author

**T00-R1-20261216** tested signed report attribution and counter integrity on two CPU workers. The pilot accepted 30/30 valid controls. The verifier rejected 30/30 challenges for the assigned reason. Each trial involved one fresh Pod and one pair of reports. Only the API counter case changed a stored Kubernetes object. R2.6 reuses C3 without new measurements. All four reserved VMs were deallocated.

[Report](experiments/T/T00-R1-20261216/README.md) · [Frozen roster](protocol/T00-R1-20261216/slots.csv) · [Raw trials](experiments/T/T00-R1-20261216/records) · [Counts](experiments/T/T00-R1-20261216/analysis/counts.csv) · [Figure](experiments/T/T00-R1-20261216/analysis/attribution.pdf) · [Review](review/T/T00-R1-20261216/README.md) · [Release](experiments/T/T00-R1-20261216/release.json)

## P · 15 December 2026 · Accepted by the author on 16 December

For binary reproduction of P use its [original publication](https://github.com/ihsenalaya/article2/tree/e4707c819b503d6bcfa98a29df1daa8eff617e82). The T agent adds a local signing-key option.

The new series **P00-R3-20261215** completed 40 of 40 planned trials, with ten interpretable results in each scenario and 40 expected functional outcomes. All 80 formal boundary checks found empty explicit rule tables. The same worker agent remained active throughout. The ten status withdrawals are shared with R2.2 case 2 and count once. Hash-only changes left local TCP access active in ten trials while the verifier rejected the mismatched policy. For rule, mode and status interventions all 30 connections returned EPERM.

[Report](experiments/P/P00-R3-20261215/README.md) · [Frozen protocol](protocol/P00-R3-20261215/README.md) · [Raw trials](experiments/P/P00-R3-20261215/records) · [Table](experiments/P/P00-R3-20261215/verification/outcomes.md) · [Figure](experiments/P/P00-R3-20261215/analysis/policy-outcomes.pdf) · [Review and reproduction](review/P/P00-R3-20261215/README.md) · [Confirmed release](experiments/P/P00-R3-20261215/release.json)

The [inventory](review/P/P00-R3-20261215/inventory/coverage.csv) lists every scheduled trial. Of 354 cross-machine intervals, 354 met the 50 ms budget. Original placement decisions were checked from encrypted storage. Public verification covers their digests and the signed worker reports. The [preceding corrected series](experiments/P/P00-R2-20261215/README.md) remains archived separately with 40 interpretable outcomes and seven intervals above budget.

The [first series](experiments/P/P00-R1-20261215/README.md) remains intact with 36 of 40 eligible trials and eight agent restarts. It is excluded from the corrected series. [Status and limitations](STATUS.md) distinguish completed measurements from pending external review.

## Earlier V2 performance work

**The full V2 campaign remains incomplete.** Amendment 1 covers three direct scenarios on two Azure workers. Raw records cover 10/10 scheduled pairs. The functional results are interpretable for 9/10 pairs. The frozen replay classified 8/10 pairs as complete using the final driver statuses. 7/10 pairs reached that classification without post-collection recovery. In 10/10 RuntimeGuard conditions all four current workload Pods had a valid receipt bound to their policy. The global appraisal journal met its completeness criterion in 0/10 RuntimeGuard conditions. In 0/10 pairs the functional and complete-proof criteria both held. On the first RuntimeGuard attempt for pair 6, 36/48 syscall returns were recovered; 12/48 returns and the final TCP observers were unavailable. The separate retry was functionally interpretable. Counting at most one interpretable attempt per numbered pair gives 10/10 pairs. The primary counts retain the original attempt. RuntimeGuard completed the pair 2 observations before the coordinator stopped. Its original status was started. The recovery driver verified those records and closed the condition after isolation. The initial source revision was `d09e13e1db32057c975ce67b5c8b39e780868934`. Continuation used revision `441749166c66b3af3880413366ada4c5420244ca` after a change to the handling of incomplete appraisals. Session 3 used revision `49034eb12d2171369b330df1c87973d6fa37e2ea` for the one assigned retry of pair 6 and the remaining pairs. The common V2 pilot and freeze remain open. The public Zenodo v1.0.0 baseline is git commit `bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4`, DOI `10.5281/zenodo.22945789`.

[Amendment 1](protocol/block1-direct-amendment.md) · [functional and proof results](formal/block1-direct-a1/analysis/report.md) · [pair-level coverage](formal/block1-direct-a1/analysis/summary.json) · [raw records 1](formal/block1-direct-a1/export-01/) · [raw records 2](formal/block1-direct-a1/export-02/) · [raw records 3](formal/block1-direct-a1/export-03/) · [manuscript table](formal/block1-direct-a1/analysis/manuscript/direct-table.tex) · [supplementary pair 6 table](formal/block1-direct-a1/analysis/manuscript/retry-direct-table.csv) · [paired outcomes and evidence](formal/block1-direct-a1/analysis/manuscript/direct-pairs.pdf)

- [Original V2 roadmap](protocol/roadmap-v2-original.md), [experiment matrix](protocol/experiment-matrix.csv), [reviewer matrix](protocol/reviewer-matrix.csv), [provenance](protocol/provenance.json).
- [Pre-freeze review](protocol/freeze-candidate.md), [candidate inventory and evidence hashes](protocol/freeze-candidate.json).
- [Historical reanalysis and data dictionary](historical/README.md), [historical figure PDF](historical/historical-a3-e4.pdf), [PNG](historical/historical-a3-e4.png).
- [Local validation record](local/README.md), [follow-up tooling and checks](local/continuation/README.md), [paced workload validation](local/paced-workload/README.md), [short orchestration and replay on kind](local/orchestration/README.md), [Azure preflight](azure/README.md), [Azure hardware qualification](azure/qualification-20261209/README.md), [missing results by block](formal/STATUS.md).
- [Historical manuscript insert and response notes](manuscript/revision-notes.md). The revised manuscript source and original reviewer wording were unavailable in the searched workspace.

## Reproduction of completed work

Run from the root of `article2`. Historical inputs are verified byte for byte against the reference Git object by the reanalysis script. Python 3.10.12, matplotlib 3.10.9 and PyYAML 5.4.1 were used. The history script itself uses only the Python standard library.

```sh
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/reanalyze_history.py
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/figure_history.py
(cd campaigns/r1-r2-cpu-v2-20261209 && sha256sum -c SHA256SUMS)
```

The checksum file covers the published snapshot. Run checksum verification before any regeneration or new local validation. JSON and CSV keep missing observations distinct from measured zeros. Do not copy local evidence, cost estimates or historical rows into the formal results directory.
