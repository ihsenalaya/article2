# Independent review · P00-R2-20261215

**External review pending.** Scope is limited to R2.1 and R2.2 case 2. Count the ten status withdrawals once. No other study is authorized by this package.

Start at the [report](../../../experiments/P/P00-R2-20261215/README.md), [manifest](../../../protocol/P00-R2-20261215/manifest.json), [intervention matrix](../../../protocol/P00-R2-20261215/slots.csv) and [boundary rules](../../../protocol/P00-R2-20261215/README.md). The measured source was [1f905c6](https://github.com/ihsenalaya/article2/commit/1f905c62ad66328ea0391d5b8851f22f893b150f), the last acquisition freeze was [8c7b60d](https://github.com/ihsenalaya/article2/commit/8c7b60d6d0156d87b2a9ecd3d09539055dd62ef6) and [eeae30c](https://github.com/ihsenalaya/article2/commit/eeae30c435bf7fe90a0aee4d843d72d659844fed) archived qualification before P-001. The final publication SHA is provided separately. Verify at that revision with a Linux checkout and LF line endings. Go 1.27.5, Python 3.10.12, Matplotlib 3.10.9, Bash and GNU coreutils were used.

```sh
bash campaigns/r1-r2-cpu-v2-20261209/experiments/P/P00-R2-20261215/verify_all.sh
```

This procedure requires cached Go dependencies or access to download them. It runs a loopback control, seven replay tests, verifies manifests, rebuilds the agent, manager and verifier, and compares regenerated numbers and tables. A different toolchain can change byte digests. Reproducing the calculations does not repeat the hardware intervention. For the previous series use its original commit and [separate instructions](https://github.com/ihsenalaya/article2/tree/18ad12862455d68f1536bdbd6ff2018f841bf36d/campaigns/r1-r2-cpu-v2-20261209/experiments/P/P00-R1-20261215).

## Evidence index

| Question | Evidence | Independent check |
| --- | --- | --- |
| Corrected software | [Enrollment](../../../experiments/P/P00-R2-20261215/enrolled.json) and [digests](../../../experiments/P/P00-R2-20261215/images.json) | Match actual running image IDs against GHCR manifests. Check the original and corrected local kernel logs. |
| Identity and exclusions | [Ledger](../../../experiments/P/P00-R2-20261215/ledger.jsonl) and [UID links](../../../experiments/P/P00-R2-20261215/verification/traceability.csv) | Require one start and seal per planned slot, distinct UIDs and marker prefixes. Exclude both pilots and the first campaign. |
| Residual rules | [Idle snapshots](../../../experiments/P/P00-R2-20261215/between) and [controls](../../../experiments/P/P00-R2-20261215/verification/controls.csv) | Check three rule tables, all configuration bytes, boot, agent UID, container, restarts, programs and maps. Verify each tracked ID is denied on exit. |
| Rule, mode and status | [Per-Pod folders](../../../experiments/P/P00-R2-20261215/records) and [effects](../../../experiments/P/P00-R2-20261215/verification/effects.csv) | Reconcile D and P, hook state, map keys, invalidation, errno, receipts, controls and signed denial counters. Inspect exec separately. |
| Hash and evidence | [Signed report index](../../../experiments/P/P00-R2-20261215/analysis/reports.csv) and [raw watches](../../../experiments/P/P00-R2-20261215/records) | Reconstruct the two fixture hashes. Replay each T with its generation, pin, time and both acceptance flags. Identify each failed check. |
| Timing | [Events](../../../experiments/P/P00-R2-20261215/analysis/events.csv), [timing](../../../experiments/P/P00-R2-20261215/verification/timing.csv) and [exceptions](../../../experiments/P/P00-R2-20261215/verification/exceptions.csv) | Check local strict order and cross-host uncertainty separately. The worker margin measures scheduling separation. It cannot establish enforcement latency. |
| Accounting | [Outcomes](../../../experiments/P/P00-R2-20261215/verification/outcomes.csv), [proportions](../../../experiments/P/P00-R2-20261215/analysis/proportions.csv) and [figure](../../../experiments/P/P00-R2-20261215/analysis/policy-outcomes.svg) | Count interpretable and contrary trials independently. Recompute the Wilson intervals with one trial per Pod. |
| Release | [Power states](../../../experiments/P/P00-R2-20261215/power.json) and [independent Azure check](../../../experiments/P/P00-R2-20261215/release.json) | Match the three launched VM names to the launch log. Check all visible CPU instances. |

## Scope of verification

D is sanitized. Signature verification of T is reproducible with public data. For D the archive includes the live issuer check and independently reconstructable hashes, with no placement token. Report this distinction. Only active-window watches are checked as continuous. Later teardown observations are separate. A missing CSV value denotes an unavailable or inapplicable quantity. Clock and observation fields ending in ns are integer nanoseconds. Client error numbers follow Linux errno. All controls use a laboratory IPv4 destination.

For a manuscript review, map policy publication and evidence appraisal to §§4.1 and 4.3, the status path to §§3.3, 4.2 and 4.4, and generation matching to §6. Keep these trials distinct from historical G1 in §8.4 and Table 7. A live Pod losing the privilege to open a new connection does not establish anything about already-open descriptors. The experiment has no GPU or confidential-computing result.
