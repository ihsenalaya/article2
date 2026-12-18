# B1-R2-20261218-C — event loss and the INCOMPLETE verdict of the signed report (R2.10)

Status: **complete, 45 of 45 positions evaluable (46 tries, one redone), independent review 0 problem.** Protocol: `protocol/B1-R2-20261218-C/README.md` (frozen before the first formal slot; questions, predictions and limits are written there).

One worker with its user space confined to two vCPU, the agent with its 1 MiB ring buffer, one reservation (lease of 1 h 33 min 43 s), five calibration slots (never counted, kept). 45 formal slots: a ladder of ten offered rates (three slots each), the mixed case (three slots under the `revision` agent, three under the `unfixed` agent) and the three attribution conditions (three slots each). Each slot is one fresh Pod and three signed reports of 30 s (`before`, `during`, `after`), each verified by the external verifier.

## Q1 — where does the agent lose events? (ladder, `revision` agent, 10 s of load)

| level | offered /s | achieved /s (mean) | slots | with loss | events lost (per slot) | loss % (min–max) | `during` incomplete | `during` conform | `after` conform | agent cores |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 | 100 | 100 | 3 | 0 | 0, 0, 0 | 0.000–0.000 | 0 | 3 | 3 | 0.05 |
| L2 | 1 000 | 1 000 | 3 | 0 | 0, 0, 0 | 0.000–0.000 | 0 | 3 | 3 | 0.06 |
| L3 | 10 000 | 10 000 | 3 | 0 | 0, 0, 0 | 0.000–0.000 | 0 | 3 | 3 | 0.08 |
| L4 | 50 000 | 49 998 | 3 | 0 | 0, 0, 0 | 0.000–0.000 | 0 | 3 | 3 | 0.16 |
| L5 | 100 000 | 99 996 | 3 | 0 | 0, 0, 0 | 0.000–0.000 | 0 | 3 | 3 | 0.26 |
| L6 | 150 000 | 149 995 | 3 | 0 | 0, 0, 0 | 0.000–0.000 | 0 | 3 | 3 | 0.36 |
| L7 | 200 000 | 199 993 | 3 | **3** | 1 519, 1 476, 234 | 0.012–0.076 | 3 | 0 | 3 | 0.46 |
| L8 | 250 000 | 249 992 | 3 | 3 | 5 271, 2 989, 2 647 | 0.106–0.211 | 3 | 0 | 3 | 0.58 |
| L9 | 400 000 | 399 961 | 3 | 3 | 67 071, 178 560, 38 767 | 0.969–4.464 | 3 | 0 | 3 | 0.89 |
| L10 | unlimited | 603 034 | 3 | 3 | 2 698 895, 2 745 151, 2 735 908 | 45.110–45.382 | 3 | 0 | 3 | 0.86 |

On this bench (two vCPU, 1 MiB ring buffer, 3 449 records) the agent lost no event up to 150 000 file opens per second (3 of 3 slots at each of six levels, 9.3 million opens attempted in the 18 slots) and lost events at 200 000 per second and above (3 of 3 slots at each of four levels). The first loss is therefore between 150 000 and 200 000 opens per second; the ladder brackets it by a neighbour on each side, and no finer threshold is claimed. The loss grows with the rate: about 0.04 % of the opens at 200 000/s, 0.2 % at 250 000/s, 1–4 % at 400 000/s, and 45 % when the generator is not paced (about 603 000 opens/s). The three slots of a level agree on the outcome (loss or no loss) at every level; the amount lost varies from slot to slot, most at 400 000/s (a factor of 4.6 between the lowest and the highest). The agent used about 0.9 of one core at the two highest levels.

## Q2 — accounting

The identity ΔGenerated = ΔEmitted + ΔDropped holds in **36 of 36** ladder and mixed slots (the node-wide counters of the agent read from the BPF map before the load and once the loss has settled), with no restart of the agent. In the same 36 slots, the number of events processed in the signed report of the `during` window equals ΔEmitted (36 of 36), the events lost reported equal ΔDropped (36 of 36) and the change of the cumulative `dropCount` between the reports equals the events lost reported (36 of 36). In every one of the 30 ladder slots the node-wide counters exceed the generator's attempts by exactly 8 opens (the audit records 7 of them as off-target events); these opens are not removed from any figure.

## Q3 — verdicts of the signed reports

All 126 windows (36 ladder and mixed slots × 3 windows, plus 9 attribution slots × 2 windows, `during` and `after`; see `report/windows.csv`) carry the verdict the table of the protocol predicts from the report itself (126 of 126), and the external verifier gives the expected answer in 126 of 126 (valid for `conform` and `violation`, rejected through the completeness check for `incomplete`).

* **Ladder.** `before` conform in 30 of 30. `during`: conform at L1–L6, **incomplete** at L7–L10 (12 of 12 slots with loss, verifier invalid 12 of 12). `after`: **conform in 12 of 12 slots that had lost events**, i.e. the report returns to COMPLIANT in the first window without new loss.
* **Mixed case** (one refused open of the fake credential file, then the unlimited load; 44.5–45.5 % of the 6.0 million opens lost in the six slots):

| arm | slots | with loss | `during` | `after` |
|---|---|---|---|---|
| `revision` (violation keeps priority) | 3 | 3 | **violation** 3 of 3 (verifier valid, not compliant), the loss stays in the payload | violation 3 of 3 |
| `unfixed` (the agent archived with the submitted version) | 3 | 3 | **incomplete** 3 of 3 (verifier invalid), the violation is not in this report | violation 3 of 3 |

The `after` window keeps the verdict `violation` in both arms because the violation counter of the Pod is cumulative since the Pod started (rule of the protocol). Under the agent of the submitted version the violation was **not visible in the window that held it**; it appeared one window later. The patch changes exactly that and nothing else in these slots.

Predictions P1 (identity), P2 (report equals counters), P3 (verdicts follow the table; `after` returns to conform) and P4 (the `unfixed` arm shows INCOMPLETE where the `revision` arm shows VIOLATION) all held. None failed.

## Q4 — where do the extra opens of the historical trials come from?

Nine attribution slots, `revision` agent, 1 000 attempts on the target (A2, A3) or none (A1), the agent's count for the Pod compared with a kernel-side trace of every `open`, `openat` and `openat2` of the node (`perf record -a --all-cgroups`):

| control | gate created by | slots | opens attempted | counted for the Pod, off target (mean, min–max) | kernel trace, off target (mean, min–max) |
|---|---|---|---|---|---|
| A1 | `kubectl exec touch`, nothing opened | 3 | 0 | 8.0 (8–8) | 19.0 (19–19) |
| A2 | `kubectl exec touch`, 1 000 opens | 3 | 1 000 | 8.0 (8–8) | 19.0 (19–19) |
| A3 | host, outside the measured cgroup, 1 000 opens | 3 | 1 000 | **0.0 (0–0)** | **0.0 (0–0)** |

* The Pod's count of opens is exactly the generator's 1 000 plus 8 in A1/A2, and exactly 1 000 in A3. The 8 come with the `kubectl exec` that creates the gate: they are absent when the gate is created from the host.
* In the kernel trace the same exec chain appears as 19 opens: 18 by `runc:[2:INIT]` and 1 by `touch` (identical in the six slots). The trace of A3 holds the generator's 1 000 opens and nothing else; the generator's own trace count equals its attempts in A2 and A3 (1 000 of 1 000).
* **What this series does and does not show.** It identifies the source of the extra opens (the `kubectl exec` trigger chain, not the agent and not the generator) and measures it at 8 counted opens per trigger. It does **not** reproduce the number 26 of the earlier series: the historical device used another wrapper and image, and no flat subtraction is applied to any measurement of this series or of the earlier ones.
* **Not explained.** In the A3 slots the node-wide counter of the agent exceeds the kernel trace by 11–12 opens (1 011 and 1 012 against 1 000). These opens are not the Pod's (its count is exactly 1 000) and are not in the trace (a window of 10 s, shorter than the counted interval of about 16 s). They are consistent with background opens of the node during the extra seconds, but this was not checked.

## Findings that are not in the tables

* **One try not evaluable, redone (B1-029, ladder L5, 100 000 opens/s).** The first try is classified `non_evaluable` / `witness_missing`: the report of the `during` window came from another policy generation than the `before` report (generation 1, then 2), so it could not be attributed to the same Pod state. The try was redone as `B1-029-r2` (evaluable, no loss, as the other two slots of L5). Both tries are kept (`records/B1-029`, `records/B1-029-r2`); the cause of the change of generation is not identified. One occurrence in 46 tries.
* **Attribution slots and the wrapper.** The wrapper starts `sleep` in a tight loop while it waits for the gate and, before the signed decision is active, the policy refuses it. Four of the nine attribution slots recorded denials of execution (27, 93, 95 and 1 154) and their `during` report is VIOLATION; the five others recorded none and are conform. The verdict follows the denial counter in all nine (as expected 9 of 9), and the count of opens is not affected (A3: 1 000 of 1 000 in the slots with and without denials). These slots are not evidence about the verdicts of the ladder.
* **Verdicts of the calibration.** Calibration slot BP-02 (mixed, `unfixed` arm) showed the same behaviour as the formal mixed slots (`during` incomplete with 2.67 million events lost, `after` violation); BP-01 (attribution) is the slot where the `during` report was taken in the middle of the load (473 opens counted against 1 008 in the next report), which led to the change below.
* **The offered rate is reached.** The generator's achieved rate is within 0.01 % of the offered rate at every paced level up to 400 000 opens/s (L1–L9); the unlimited level reached 603 034 opens/s (mean of three slots).

## Changes after the freeze (disclosed)

* **Analysis of the attribution slots.** The audit takes the count of opens of an attribution slot from the `during` report, which can be taken while the load is still running (calibration slot BP-01: 473 against 1 008). The analysis (`report/eanalyze.py`) and the independent review (`review/B1/B1-REVIEW-20261218-C/check.py`) were changed after the freeze to use the cumulative count of the last report (`after`) and to report the `during` count in a separate column (`counted_opens_during_report`, equal to the last count in 8 of 9 slots; see `report/attribution.csv`). The version of `eanalyze.py` committed at the freeze is in the history of the repository. Nothing else of the analysis or of the tooling was changed after the freeze.
* No criterion was relaxed to obtain an evaluable slot.

## History of the series and disclosures

* This is the **third series of the design.** `B1-R2-20261218-A` (frozen and published as commit `ac7330aff`) reserved its lease at 10:20:41 UTC but never started a machine (the link between Windows and WSL failed for about ten minutes; the host-side script gave up waiting for a lease); `B1-R2-20261218-B` ran three calibration slots and stopped, as designed, at the fourth, because the calibration row of the attribution slot carried a rate of 1 000 per second where the plan is 100 (a defect of the calibration roster only; the formal roster was correct). Both released their lease and verified the machines deallocated; their records are published and no formal slot ran in either. A reservation is single-use, so this series has a new identifier. The roster and its check were corrected before this series (the check now compares the rate of every row with the plan), and the calibration order puts the unproven paths first.
* **Release record written by hand.** After the 45th position the machines were deallocated and the views recorded at 12:13:21 UTC, but the controller's last view of one machine (`runtimeguard-worker-b`) failed on the Windows–WSL link, and the release step raised `unconfirmed release`. A live check at 13:42 UTC confirmed that the four machines were `PowerState/deallocated`. The `finished` record was then written with the framework's own function from the live views (utc of the last recorded views), the allowance ledger was closed by the usual script (5 623 s) and the stop guard (deadline 14:54 UTC) was cancelled only after the deallocation was confirmed. No result depends on this step.
* **Policy generation change in one try** (B1-029, above) and the redone try are in the ledger (`ledger.jsonl`, 138 rows).
* The host clock was sampled for the whole lease (21 595 samples between the reservation and the release, no fault): the Windows host clock moved by at most 87 ms against the monotonic tick, against a tolerance of 5 s; the largest gap between two samples was 406 ms.
* A **development session** (about 45 minutes, 09:11–09:54 UTC) precedes the freeze; it fixed the levels, the single enforcement mode and the confinement. It is not part of the results, its outputs are not published and its figures are not used. Its cost, about 0.8 USD, is not in the allowance ledger.
* Machines: all four were verified `PowerState/deallocated` at the end; the restoration of the bench (agent image, cpusets, rules) is in `restored.json` and `restore-check.json`, the power states in `power.json` and `status.json`.

## Limits

* **Two-vCPU emulation.** The guest kernel refuses to take CPUs offline, so user space is confined to two CPUs by cpusets; interrupts and kernel threads can use the other six. The threshold of 150 000–200 000 opens/s is a property of this bench (kernel 6.8, two vCPU by cpuset, 1 MiB buffer), not a constant of the agent.
* **One mode, one target, one node.** Every slot uses `enforce`; the target is `/etc/hostname`; one Pod at a time on one node. No concurrent Pods, no loaded control plane, no other kernel.
* **Ring buffer of 1 MiB only.** The smaller buffers (64 KiB, 4 KiB) of the plan were not run, because loss occurs with the 1 MiB buffer.
* **The trace counts system calls, not paths.** The attribution is by cgroup and thread name; `bpftrace` is not installed on the worker.
* Three slots per level show whether the outcome is stable (3 of 3 or 0 of 3); the amount lost is not estimated more finely (it varies by up to a factor of 4.6 at 400 000/s).

## Not performed ("non réalisé")

The 64 KiB and 4 KiB buffers; more generator processes than the node allows; several nodes, other kernels, other agent versions, concurrent Pods, a loaded control plane, other targets than `/etc/hostname`; a path-level trace of the opens; an explanation of the 11–12 node-wide opens that exceed the trace in the A3 slots.

## Cost

Lease of 5 623 s (reservation 10:39:43 UTC, release 12:13:21 UTC), 1.65 USD in the allowance ledger (cumulative 68 703 s, 20.21 USD of the 70 USD and 60 h cap), plus the unledgered development session. No GPU and no H100 were used.

## Files

`records/B1-NNN/` the sealed archive of each slot (pilot files, the three reports and their verification, node counters, BPF maps, CPU samples, kernel trace of the attribution slots, audit inputs); `records/B1-029/` and `records/B1-029-r2/` both tries; `analysis/B1-NNN/` the audit and classification; `calibration/` the five calibration slots; `report/` the aggregate (`table.md`, `ladder.csv`, `levels.csv`, `mixed.csv`, `attribution.csv`, `attribution_levels.csv`, `accounting.csv`, `windows.csv`, `slots.csv`, `tries.csv`, `results.json`, `eanalyze.py`); `ledger.jsonl` the lease ledger;
`../../../review/B1/B1-REVIEW-20261218-C/` the independent review (derived again from the raw archive without the audit code: 0 problem, 45 slots). The records of series A and B are in `../B1-R2-20261218-A/` and `../B1-R2-20261218-B/`.
