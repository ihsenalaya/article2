# QCPU • timed publication and lock checks

**Functional checks passed within the stated scope. Timing qualification remains limited.** Engineering extension for P00-R1-20261215, 15 December 2026. No formal repetitions. This extends the [earlier Azure check](../cloud/README.md) and [collector recovery check](../recovery/README.md). No Azure VM or GPU was started for this extension. The [plan](plan.md) and [bounded writer](soak.py) were published before the first sample. External review is pending.

## One-hour session

A single background writer ran on the local WSL host. A clean private clone generated disjoint batches of numeric records. The dispatcher published them to the revision branch. A separate clone recovered each remote tip and checked its manifest and the sample bytes against the corresponding prefix of the private journal. The worker exited after the last batch. No recurring job was installed.

| Receipt UTC | Checkpoint | New samples | Manifest entries | Previous receipt interval |
| --- | --- | ---: | ---: | ---: |
| 15:44:24 | Protocol ac56f19 | 0 | 101 | — |
| 16:04:32 | [Minutes 0–20](minute-20.jsonl) de4d4a2 | 21 | 102 | 1,208 s |
| 16:24:35 | [Minutes 21–40](minute-40.jsonl) dd05d1d | 20 | 103 | 1,203 s |
| 16:44:39 | [Minutes 41–60](minute-60.jsonl) 75f1116 | 20 | 104 | 1,204 s |

The [receipts](confirmed.txt) record when the writer confirmed the remote tip. The [replay](verify_time.py) checks ancestry and reconstructs the complete file inventory of each recorded commit. Every delta matches the declared batch and manifest. All 61 samples were present once in order, and all three receipt intervals were below 50 minutes. The largest observed interval was 20 min 08 s. The [computed result](time.json) covers a single uninterrupted session with small, predefined batches. A longer outage, large experimental exports or contention between independent sessions would require separate checks.

## Timing limitation

The same 61 observations span 3,600.014775421 s on the local monotonic clock and 3,610.255031188 s on realtime. The difference reached **+10.240255767 s**. It increased by 0.113 to 0.222 s per sampled minute. Both elapsed spans exceed one hour. All receipt intervals are comfortably inside the delivery limit. This timing discrepancy does not change the delivery or binary enforcement outcomes.

The [timing note](clock-method.md) records the first diagnostic, an additional two-minute comparison and the analysis rule for subsequent experiments. The [numeric series](clocks.json) preserves the difference for every sample. The local observation provides no Azure clock calibration. No source timestamps were changed. Cross-host latency claims require bounds applicable to the hosts and events being compared. An interval containing zero leaves the order indeterminate.

## Optional BPF lock

In a disposable guest with kernel 6.8.0-1064-azure, a benign load succeeded, failed with EPERM while the lock was active and succeeded following normal loader shutdown. The kernel event and linked program were present during the refusal. An independent rebuild and second guest boot reproduced the outcome. All four program tags matched both previous Azure worker inventories. This isolated check used the original loader and object. The live Azure cluster was not operated with the lock active. See the [method, preparation failure, results and scope](lock/README.md).

## Reproduction

Use a complete Linux amd64 checkout with the recorded toolchain, including the frozen source commit 1da5ef67c206fa003764fdded601aa2b0839d746. From the repository root run

```bash
bash campaigns/r1-r2-cpu-v2-20261209/qcpu/continuity/reproduce.sh
```

This checks the earlier local and Azure exports, collector recovery, timing records, lock driver hash and both guest traces. It uses no cloud resources, live guest or GitHub writer. The [additional controls](test_controls.py) reject missing samples, deadline breaches, incomplete lock witnesses and invalid timing bounds. Replaying a captured session does not repeat the elapsed hour.
