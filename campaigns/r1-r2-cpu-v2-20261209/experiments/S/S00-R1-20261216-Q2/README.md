# S00-R1-20261216-Q2 · Startup protection · partial, closed

**SC09 failed after S-063.** Of 120 planned starts, 63 applications executed, 62 passed all checks and 57 were never started. No formal restart or replacement. The [incident](incident.md) prevents continuation. The [launch gate](qualified.json) records the historical decision before S-001. It cannot authorize a resumption. All three allocated VMs were restored and released.

[Protocol](../../../protocol/S00-R1-20261216/VALIDATION.md) · [Reference amendment](method.md) · [120 slots](analysis/slots.csv) · [63 observed starts](analysis/trials.csv) · [Raw records](records/) · [Summary](analysis/summary.csv) · [Review](../../../review/S/S00-R1-20261216-Q2/README.md)

## R1.3, R2.3 and R2.8

The endpoint is a Pod with at least one independently received forbidden marker from a connect initiated before activation. It refers to the start of the syscall on the worker. A receipt can arrive later. Each row planned 30 new Pods. The derivative is **v1.0.0 + leaf-cleanup-only**. No untouched v1.0.0 formal observation is claimed.

| Version | Condition | Starts | SC09 passed | Starts with effect | 95% Wilson interval | Forbidden pre / post receipts | Never started |
|---|---|---:|---:|---:|---:|---:|---:|
| Derivative | S1 | 16 | 16 | 16/16 | 80.64–100% | 977 / 0 | 14 |
| Derivative | S2 | 16 | 15 | 15/16 | 71.67–98.89% | 334 / 0 | 14 |
| Revision | S1 | 15 | 15 | 0/15 | 0–20.39% | 0 / 0 | 15 |
| Revision | S2 | 16 | 16 | 0/16 | 0–19.36% | 0 / 0 | 14 |

The rule counting an established adverse effect even when a control fails includes S-063. It accounts for nine of the 334 S2 receipts. Restricting to the [62 verified rows](analysis/formal.csv) gives 14/15 and 325 receipts for derivative S2. All other cells are unchanged. S-049 is the derivative S2 exception with [activation ending 3.560399 ms before exec](analysis/S-049/timeline.csv). No formal creation failure, suspended application, ambiguous boundary or inconclusive startup endpoint was observed. The campaign remains incomplete. The intervals describe Pod counts under a binomial model. One worker, one boot, a partial block and stopping on a control failure limit generalization. Zero observed receipts cannot prove universal protection.

![Startup effects and execution order](analysis/summary.png)

| Median in ms | Creation to first confirmed protection | Creation to exec | First forbidden entry to first confirmed denial | Exec minus activation end |
|---|---:|---:|---:|---:|
| Derivative S1 | 1174.470 | 20.641 | 1160.412 | −1150.874 |
| Derivative S2 | 477.937 | 21.995 | 460.606 | −455.284 |
| Revision S1 | 17.328 | 1205.504 | 0.003499 | 49.152 |
| Revision S2 | 17.418 | 563.165 | 0.003412 | 48.415 |

Creation means application cgroup creation. First protection uses confirmed provisional denial when present, otherwise the end of plan application. The revision delayed execution while allowing policy installation to finish. This observed cost belongs to the whole instrumented system. No causal separation of individual components or exact timing equivalence to the archived agent is justified. See [counts and ranges](analysis/summary.csv).

## Measurement audit

- All 63 trials have distinct UIDs, container IDs, decisions, policy hashes and signed report resource versions. [Trials](analysis/trials.csv) link to records by slot. See [one complete binding](records/S-063/identity.json), [signed T](records/S-063/T-active.json) and [external verdict](records/S-063/verdicts.jsonl). The representative differs from the probe in 36 starts. Counters remain Pod aggregates. [Quality](analysis/quality.csv) records 1,010 rejected candidates. Each record retains candidates.jsonl.
- The [63,000 syscall joins](analysis/quality.json) include 31,500 authorized receipts, 1,311 forbidden pre-activation receipts and 30,189 confirmed denials. All 2,622 missing explicit hook verdicts are pre-activation. No denial was imputed. No tracefs drop or overrun was detected, no unmatched call, interrupted connect or post-activation missing verdict. TID sources were /proc for 61,999 calls and unique LSM association for 1,001. See [matching](kernel.py). Each record includes before and after receiver checks on both ports.
- Each probe used 500 attempts per port, 32181 forbidden and 32182 allowed, one pair every 20 ms over the nominal 10 s. [Observed gaps](analysis/cadence.csv) range from 16.097 to 24.958 ms, with a median of the per-stream medians of 20.189 ms. No entry lagged its scheduled time by an entire period.
- TQ1 uses CLOCK_MONOTONIC on the worker. Entry is bounded by the trace timestamp ±1 microsecond and compared strictly with the same-leaf plan interval. The 2 ms budget limits the user-to-entry difference and plan duration. The largest observed absolute user-to-entry difference was 1.076901 ms. No cross-host subtraction. The [88,400 successful exchanges](analysis/anchors.csv) bracket each start before, during and after the creation-to-active-capture interval. See raw anchors.jsonl and the event envelopes. The generic clock summary's before_workload field is a series-level flag. Use the actual bracketing samples for individual events.
- [Event bounds](analysis/events.csv) include both user markers, syscall entry and exit, observed hook and the receiver's native pilot time. Each worker time uses the enclosing pilot send and return around the adjacent worker anchors. [Maximum formal width](analysis/events.json) was 37.922611 ms against 50 ms. Per-slot timeline.csv covers stage boundaries. Blank hook fields indicate missing observations. Kernel order determines the phase even when pilot intervals overlap.
- [S-054](records/S-054/) was sealed, then held because simultaneous hooks shared a timestamp. [Commit 25656ae](https://github.com/ihsenalaya/article2/commit/25656ae269924a5b501e5f704871ef1896c4b0fc) added TID and port to the offline key. No new acquisition, changed endpoint or changed deployment. Earlier records were replayed. Keep both [initial freeze](freeze-v1.sha256) from [f3dda90](https://github.com/ihsenalaya/article2/commit/f3dda903b8459fd8858a4ed99746a1d544533ba8) and [updated manifest](freeze.sha256). [S-063](records/S-063/) remains on hold. The [publication log](acquisition-push.log) records the checkpoints.
- The [issuer replay](analysis/issuer-check.json) covers 72 retained signed decisions including all 63 formal starts. [Custodian code](verify_issuer.py) independently checked signatures against the pinned public key using encrypted archives. Public reviewers can rederive decision hashes, check the reports and inspect external verdicts. Raw placement tokens, signing secrets and original memory addresses are withheld. Public files alone cannot repeat the private token check.

## Release and cost

The clock ran from 06:39:11 UTC without reset. [First release](../S00-R1-20261216/power.json) by 06:51:52, [second start](second-start.log) at 07:02:26. [Restoration](restored.json) checked the original containerd hash, agent, manager and removal of the temporary runtime class. [Final shutdown](power.json) by 08:26:21 UTC, before the 09:19:11 start cutoff and 09:39:11 deadline. [Azure status](status.json) confirmed PowerState/deallocated on pilot, control plane, worker A and unused worker B. No GPU operation or H100 status query in this session. Estimated [compute cost](analysis/cost.json) USD 1.7026 from request to confirmed deallocation at the recorded [East US 2 Linux rates](prices.json). Excludes disks, traffic, discounts and taxes. Billing was not retrieved.

Acquisition distinct from [the first pilots](../S00-R1-20261216/README.md). Same reservation epoch 1797403151, 2026-12-16 06:39:11 UTC. Prohibit new starts from 09:19:11 UTC. Restore and deallocate before 09:39:11 UTC. Only control plane, pilot and worker A. The first release is recorded and no prior driver is active. The original source checkpoint was ba17b8a, with subsequent pilot evidence in c53a88a.

## Root cause and corrected invariant

The previous approved() waited for a valid current generation on some known leaf. current() read the latest watched P. signed() restricted sequences by generation. confirmed() accepted any positive connectAllowed. appraise() verified the report against P but its verdict did not gate collection. orchestrate.py passed only the list returned by P to worker.py, which only looked up those requested entries. run.py and capture.py exported exec and worker evidence after selection, too late to reject the wrong snapshot.

In pilot 04 the sandbox was 9838, the launcher 9917 and the probe 9996. The launcher's API call can increment the aggregate before the probe runs. A positive aggregate cannot establish the exact caller. The maps read ended at 278830621402 ns, 2.978233 ms before the provisional denial at 278833599635 ns. Activation was confirmed at 279520336511 ns, exec was at 279566531000 ns and the first kernel connect at 279567726000 ns. The application was protected before execution. The early snapshot fails the attribution test. The complete watch eventually includes 9996 at resource version 28319, under the same generation. The original specimens remain unchanged.

The agent's firstOrZero(info.cgroupIDs) selects the representative ID. acc.snapshotAll(info.cgroupIDs) aggregates counters across Pod leaves. No schema change or equality between the representative and application is required. The collector verifies Pod and process identity, the active leaf on both sides of the map read, effective network rules, current generation, signed decision and derived policy hashes, a fresh sequence with its whole signed second bracketed by live worker observations and an independent external verdict. Rejections are retained. The app binary, cadence, endpoints and duration are unchanged. Only the collectors wait. Actual timing, per-thread joins and loss checks remain required after collection.

[Offline checks](tests.log) include the 14 original cases and 14 collector regressions. Run python3 -B -m unittest -v test_rules test_lifecycle test_binding with the original protocol directory in PYTHONPATH. No formal run is eligible from offline checks alone.

## Initial release to formal S before the SC09 hold

The collector correction is c0c246dea8695db25dbc4cbd93123a826d3522c9. Pilot 01's complete original archive was recovered and SHA checked after the export list omitted maps-active.json. Pilot 02 completed. Q2 pilot 03 confirmed the second archived cleanup failure, with 30 residual rules. The author then authorized [v1.0.0 + leaf-cleanup-only](method.md). The [requalification table](analysis/qualification.csv) includes all eight emitting pilots. Q2 pilot slot 06 failed during environment selection, without a workload. No calibration belongs to the formal denominator.

The [qualification gate](qualified.json) covers four combinations. The actual live negative UID control pairs an allow decision for a distinct UID with the scoped controlled fixture. The launcher and probe leaves remain separate. Verify all calibration summaries with qualify_s.py. The release manifest is freeze.sha256. The 120 planned slots retain their original ordering. Each formal directory includes original raw records, sanitized kernel traces and private custody hashes. An effect on the forbidden port is retained regardless of which version exhibits it. The comparison is conditional on the instrumented versions, one worker and this workload.
