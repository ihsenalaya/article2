# E78-R2-20261218-B — cost of RuntimeGuard (E7) and RuntimeGuard, Tetragon and KubeArmor on their common functions (E8) (R1.4)

Status: **complete, 115 of 115 positions evaluable (116 tries, one redone), independent review 0 problem.** Protocol: `protocol/E78-R2-20261218-B/README.md` (frozen before the first formal slot; predictions and limits are written there).

Five configurations (C0 no tool, C1 RuntimeGuard with every function, C2 RuntimeGuard restricted to the common functions, C3 Tetragon 1.7.1, C4 KubeArmor 1.7.8) on the same worker, five applications (Nginx, PostgreSQL, Redis, CPU inference, Go compiler), four blocks
(each block runs the five configurations once on the five applications, 25 slots), plus fifteen probe slots (C2, C3, C4 on the five applications). One Pod per slot, one reservation (lease 2 h 52 min), 8 calibration slots (never counted, kept).

## E7 — cost of RuntimeGuard (C1 against C0)

Difference of throughput in % inside a block, mean over the four blocks and 95 % Student interval (negative = cost). Throughput is requests/s (Nginx, Redis, inference), transactions/s (PostgreSQL), builds/min (compiler).

| application | throughput | p50 latency | p99 latency |
|---|---|---|---|
| Nginx | −7.3 [−17.5, +2.9] | +15.5 [+9.0, +22.1] | +106.4 [+71.4, +141.4] |
| PostgreSQL | −1.4 [−1.9, −0.9] | – | – |
| Redis | +0.2 [−1.7, +2.1] | −1.8 [−9.8, +6.3] | +7.2 [+4.4, +10.1] |
| inference | −11.3 [−13.7, −9.0] | +19.2 [+17.3, +21.1] | +9.3 [+6.2, +12.3] |
| compiler | −0.9 [−5.4, +3.6] | – | – |
| **all five (equal weight)** | **−4.1 [−7.1, −1.2]** | – | – |

CPU and memory during the timed load (mean over the 20 performance slots of each configuration): host busy fraction 0.466 (C0), 0.490 (C1), 0.491 (C2), 0.470 (C3), 0.497 (C4); cores used by the tool 0.150 (RuntimeGuard agent, 91 MiB), 0.007 (Tetragon, 150 MiB), 0.122 (KubeArmor, 177 MiB).

## E8 — the common functions (executable allow list and two denied files)

Throughput difference in % over the five applications (mean of the five per block), 95 % interval, four blocks:

| comparison | difference |
|---|---|
| C2 (RuntimeGuard, common functions) against C0 | −4.3 [−7.4, −1.2] |
| C3 (Tetragon) against C0 | −0.2 [−3.9, +3.6] |
| C4 (KubeArmor) against C0 | −8.0 [−11.6, −4.4] |
| C3 against C2 | +4.7 [−0.6, +10.1] |
| C4 against C2 | −4.0 [−6.7, −1.3] |
| C4 against C3 | −7.6 [−11.3, −3.9] |

The difference between the tools is carried by one application: on CPU inference C2 costs −10.9 [−13.4, −8.4], Tetragon +2.3 [−1.7, +6.2] (not distinguishable from zero) and KubeArmor −31.6 [−34.2, −29.1]. On PostgreSQL the three tools cost −1.5, −0.4 and −3.3 %; on Redis and the compiler no cost is distinguishable from zero for any tool.
The full per-application table (all comparisons) is in `report/table.md`.

**Do the three tools refuse the same operations?** On the nine forbidden cases of the common functions (four executions X1–X4, five file cases F1–F5) over the five applications: 40 of 45 cells give the same outcome. The five that differ are all the same case, **X3** (execution from memory: `memfd_create` then `execveat` with `AT_EMPTY_PATH`):
RuntimeGuard refused it in 5 of 5 applications, Tetragon and KubeArmor did not (5 of 5 had their effect). The other eight cases were refused before their effect by all three tools in all applications. The controls (allowed program, harmless file) worked in all 20 probe slots of each configuration (no false refusal), and the sentinel probes of the performance slots
(forbidden program and fake credential file, policy and after-load phases) were refused before their effect in 80 of 80 probes in each of C1, C2, C3 and C4, so every performance figure was measured with the rules in force.

**Counters.** The refusals counted by each tool equal the refusals the probe helper saw: Tetragon's override counter in 25 of 25 slots, KubeArmor's `Block` alerts in 25 of 25, RuntimeGuard's signed counters in 44 of 45 (see the finding below). Tetragon exports several events per refusal (3 809 `process_lsm` events for 170 refusals), so its override counter, not its event count, is the figure compared.

## Findings that are not in the tables

* **One discordance with RuntimeGuard's counters (E78-062, Redis, C2).** The signed reports of the slot (sequences 5 and 6) counted 3 denied file opens, as the helper saw. The last report (sequence 7, read at teardown) counted 18, with the execution counter unchanged at 3. The 15 extra denials appear after the load and are not explained; the other 44 RuntimeGuard slots agree exactly. The slot is kept as evaluable (a discordance is a finding, not an exclusion rule) and the cause is open.
* **One start failure, redone.** The first try of E78-020 (Redis, C1, block 1) never reached its operations: the agent refused the Pod's policy for the whole 45 s activation wait (`hash(P_received) != hash(derive(D))`), so no operation ran and the try is classified `suspended`/`start_failed`. It was redone as `E78-020-r2` (evaluable); both tries are kept (116 tries for 115 positions).
  One occurrence in 116 tries; the cause is not identified.
* **Nginx cannot support a cost claim.** Pod-to-pod noise of about 10–12 % (2/16, 4/64 and 8/128 workers/connections were tried in the development session) gives paired intervals of ±10 to ±22 points at four blocks; the figures are reported as they are. Its latencies move clearly (p99 +106 % under C1) but the same noise applies.
* The unfavourable results are kept: RuntimeGuard costs about 11 % of throughput and about 19 % of p50 latency on CPU inference, and its p99 latency on Nginx roughly doubles; KubeArmor costs about 32 % on inference.

## Limits (read before quoting)

* Four blocks, one worker (8 vCPU), five applications, kernel 6.8.0-1064-azure, one version of each tool, the legitimate workloads of E5. A difference smaller than its interval is "not distinguishable from zero at this precision", not "no cost". The number of blocks was fixed before the data were seen and was not increased after.
* The common functions are an executable allow list and the denial of two files; RuntimeGuard's network and device rules, revocation and signed evidence are part of C1 only. KubeArmor 1.7.8 had to be patched to enforce on this bench (host process namespace, procfs mount, controller removed; see the protocol); Tetragon needed the `Post` action to export refusals.
* The helper reports a refusal for `EPERM` or `EACCES` (KubeArmor refuses with `EACCES`); every refusal is still checked against the independent effect on the host and against the tool's counter.
* The X3 outcome was seen on three probe slots of the development session before the freeze; it was not written as a prediction and the formal slots decide (they confirm it).

## History of the series and disclosures

* This is the **second series of the design.** `E78-R2-20261218-A` (seven blocks, 190 slots, lease of 9 h 10 min with raised per-lease caps) was stopped after 25 of its 190 slots, all evaluable, because the publication of one unit was refused when another actor had pushed to the same branch and the controller did not handle it; the sealed ledger of A is kept and **not pooled** with this series. Before A ran, its first launch was refused by the 6 h per-lease limit before any machine started, and its second launch lost a race with the outer guard (`outer-bound`) and was released.
  The per-lease limits (6 h, 6.50 USD) were restored for this series (lease of 5 h, cap 5.50 USD). The README of series A quotes a rate of 0.794 USD/h; the rate of the ledger, 1.059 USD/h (two D4 and one D8 machines), is the correct one.
* Changes made between the series, all before any formal slot of this one: the publication helper now fetches, rebases and retries; the restoration check reads RuntimeGuard's maps (the inventory it used had no map data); the number of blocks went from seven to four (author's limit of four hours per experiment; series A ran under the seven-block design).
* A **development session** (all configurations and applications, a complete block and a repeat) and a feasibility session precede the freeze; they are not part of the results and are not published. Their cost, about 3.3 USD, is not in the allowance ledger.
* The host clock was sampled for the whole lease (39 563 samples, no fault): the Windows host clock moved by at most 144 ms against the monotonic tick during the lease, against a tolerance of 5 s. The lease lasted 10 318 s (2 h 52 min) instead of the 3 h 40 min expected because the slots were quicker than in the development session.
* Machines: all four were verified `PowerState/deallocated` at the end; the restoration (agent, manager and audit configuration, runtime class, kernel maps) is in `restored.json`, `restore-check.json` and `power.json`.

Cost: 10 318 s of lease, about 3.04 USD in the allowance ledger (cumulative 62 228 s, 18.31 USD), plus the unledgered development sessions.

## Files

`records/E78-NNN/` the sealed archive of each slot (pilot files, probe lines, host facts, CPU samples, signed evidence and policy objects, kernel maps, the tool's own counters); `records/E78-020/` and `records/E78-020-r2/` both tries; `analysis/E78-NNN/` the audit and classification; `calibration/` the eight calibration slots;
`report/` the aggregate (`table.md`, `perf.csv`, `paired.csv`, `summary.csv`, `resources.csv`, `probes.csv`, `sentinels.csv`, `tools.csv`, `agreement.csv`, `slots.csv`, `results.json`, `eanalyze.py`); `ledger.jsonl` the lease ledger;
`../../../review/E78/E78-REVIEW-20261218-B/` the independent review (derived again from the raw archive without the audit code: 0 problem, 115 slots).
