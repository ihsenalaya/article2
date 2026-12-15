# P00-R2-20261215 · Policy validation and revocation by status

**40 of 40 trials were interpretable. All 40 matched the prespecified functional expectations.** There were 40 distinct UIDs, 80 distinct tracked cgroup IDs, no replacements and no agent restarts. All 80 formal pre- and post-trial checks found empty explicit rule tables. These conclusions apply to one CPU worker. Independent review is pending.

[Protocol](../../../protocol/P00-R2-20261215/README.md) · [Raw records](records) · [Trial table](analysis/trials.csv) · [Independent review guide](../../../review/P/P00-R2-20261215/README.md)

![Observed TCP, verification and strict eligibility outcomes by case](analysis/policy-outcomes.png)

[PDF](analysis/policy-outcomes.pdf) · [SVG](analysis/policy-outcomes.svg) · [Machine-readable outcomes](verification/outcomes.csv) · [Intervals](analysis/proportions.csv)

| Case | Planned | Sealed | Conclusive | Matching | Contrary | Excluded | Missing | Resumed | Receipt | TCP EPERM | Invalid T vs P | Wilson 95% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Extra rule | 10 | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 0 | 10 | 10 | 72.2%–100.0% |
| Audit mode | 10 | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 0 | 10 | 10 | 72.2%–100.0% |
| Hash only | 10 | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 10 | 72.2%–100.0% |
| Status revoked | 10 | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 0 | 10 | 10 | 72.2%–100.0% |

Counts refer to fresh Pods. Receipt and denial refer to the TCP witness after the intervention. A verifier rejection can coexist with a successful connection. Wilson intervals describe the fraction of conclusive trials with the expected outcome on one shared host.

The [publication renderer](render.sh) corrects the frozen figure caption to specify the actual checks before setup and after teardown. No calculation or inclusion criterion changed.

## Interpretation for R2.1 and R2.2 case 2

- **Extra rule and audit mode.** The worker rejected the published change in all 20 trials. All ten attempts to execute the added path also returned EPERM with corresponding signed denial counts. T reported unknown and the authorization-state-present check failed. The published audit value in the mode trials did not disable kernel enforcement.
- **Hash only.** In all ten trials the client connected and the pilot received the marker. Only decision-hash failed in five trials and only policy-hash failed in five. The generation and signature checks passed. Each external verdict had valid=false and authorized_and_compliant=true. A consumer using the second flag alone would accept these mismatches.
- **Status revoked.** All ten decisions remained present. The operator rewrote P as rejected in audit mode with empty binding and derivation. The kernel retained enforced denial on both cgroups. T reported revoked for the original UID and kept the earlier decision ID and hashes. The rewritten policy caused decision-id, decision-hash and policy-hash checks to fail. The signed revocation is distinguishable from a valid grant.

In the 30 denial trials, 60 tracked invalidations preceded the corresponding TCP attempts on the worker clock. No post-intervention marker was received in these trials. All 40 trials had successful positive controls, including a final check at least ten seconds after the last operation. [Effect details](verification/effects.csv) separate the time of intervention from resource teardown.

## Integrity, cleanup and exceptions

The controller recorded 281 signed in-window reports, with no sequence, previous-digest, signature or generation failures. The largest reported drop count was 0. All 80 selected live appraisals replayed with matching structured verdict, return code and diagnostics. The [traceability file](verification/traceability.csv) includes independent fixture and policy hashes. All 40 final API snapshots passed signature verification. In 40 cases they had a later sequence than the last in-window report. Intermediate post-window sequences are outside the continuous collection period.

The same agent container, monitor epoch, worker boot, map and hook IDs remained in place. All explicit rule counts were zero across the 80 [formal boundary checks](verification/controls.csv) and four pilot checks. At the final idle snapshot 114 configuration entries still enforced denial. These entries are intentional. The 4,096-entry configuration map's long-run capacity and reclamation were not tested.

Readiness updates encountered Kubernetes version conflicts in P-015, P-021. Setup invalidations occurred before a verified grant in P-004, P-019, P-021. All affected trials reached a verified baseline before intervention. See [all exceptions](verification/exceptions.csv), including clock limits.

The pilot observed 54,412 of 54,412 requested exchanges. All 356 event intervals were bounded. Of these, 349 met the 50 ms budget. The following intervals are indeterminate at this resolution for cross-host comparisons — P-006 maps-after (50.035383 ms), P-008 maps-after (50.154271 ms), P-010 maps-after (50.122540 ms), P-032 maps-before (50.212371 ms), P-034 maps-after (50.394380 ms), P-035 maps-after (50.694532 ms), P-036 maps-before (50.103787 ms). They do not enter any cross-host ordering claim. Local order remains independently verifiable in [timing.csv](verification/timing.csv).

## Design and eligibility

This is a full 40-slot series for R2.1, with the ten status withdrawals counted once for R2.2 case 2. The [frozen protocol](../../../protocol/P00-R2-20261215/README.md) retains the [original roster](../../../protocol/P00-R1-20261215/slots.csv), balanced blocks and seed. The unit is a fresh Pod. Each of the four interventions occurs once in each block. Ten hash trials cover five decision and five policy hashes. The [previous series](../P00-R1-20261215/README.md) remains separate, with 36 of 40 eligible and eight agent restarts. No trial from that series contributes to this one.

The [software correction](../../../../../ebpf-agent/checks/leaf-cleanup/README.md) handles retired cgroups when the leaf set shrinks, even if the generation is unchanged. The earlier tracker could forget both container IDs when the parent became the sole remaining cgroup. The agent now retires missing IDs, withholds grants during termination and retries incomplete cleanup. A local kernel regression reproduced the prior stale rule and verified its removal on the corrected build. See the [new kernel log](../../../protocol/P00-R2-20261215/checks/guest.log).

Before formal measurement the local manager image failed to start as an unprivileged user on the cluster. Repackaging the identical binary with executable permissions restored the original manager digest. No trial was attempted with the unusable image. The [positive pilot](calibration/check-01) then revealed a late publication of evidence after early deletion. Its [signed report](between/check-01-late.json) and [empty rule tables](between/check-01-first-idle.json) are retained. The final API object is now read after namespace removal and exported before evidence deletion. The positive pilot's missing post-check was completed without repeating the pilot. A [negative status control](calibration/check-02) passed the amended procedure. Both pilots and all deployment work precede the formal ledger.

### Evidence and timing

- The decision D is separate from the published policy P and signed report T. The issuer verifies the exact Ed25519 signature locally. It archives the token, payload and public key digests in each issuer.json. The signed placement token is withheld. A reviewer can recompute the fixture payload, canonical D and P hashes and verify the worker signatures independently. The public data do not allow independent rechecking of the original issuer signature. The submitted fixture uses test values for the evidence and policy requests and runtime metadata. Its runtime class string does not demonstrate a confidential runtime.
- The worker validated D with trust checks enabled. The private pilot on a separate VM ran the verifier as an unprivileged process against the [pinned public key](../../../qcpu/cloud/records/run-02/runtimeguard-worker-a/public.hex). The raw verdict records include options, time, return code, standard output and diagnostics. A positive verdict requires both valid and authorized_and_compliant. This appraisal alone cannot establish complete mediation.
- The [trial ledger](ledger.jsonl) links each attempt to its checksum file and teardown hashes. Each [trial directory](records) contains both policy versions, sanitized decisions, Pod identity, signed evidence, API watches, client and receiver journals, controls, map snapshots, logs and four-timestamp clock exchanges. Match by trial directory, workload UID and generation. A fresh TCP connection and unique receipt precede the intervention. External positive connections check the receiver before, after and at the end of at least ten seconds of observation.
- Local order uses CLOCK_MONOTONIC on the worker. A post-invalidation claim requires the client to start strictly after every relevant write's upper bound. The [event bounds](analysis/events.csv) include operation duration and projection uncertainty on the pilot clock. Use only disjoint intervals within the total 50 ms budget for coarse cross-host comparisons. The [TQ1 mapping](../../../qcpu/timing/bounds.py) does not assume symmetric delay. No 2 ms inference, throughput or propagation latency claim follows.
- Signed journals cover the acquisition window. Verification uses the report's generation and the original appraisal time. The final API snapshot after Pod deletion may have a later sequence. Its signature is checked separately. It supplies neither a continuous watch through teardown nor an additional trial. Only measured-window reports contribute to the main report count.
- A kernel denial is supported by active hook and rule snapshots, invalidation records, signed denial counters, EPERM and the independent receiver. The archive has no continuous per-syscall kernel event trace. No conclusion extends to unknown cgroups, open descriptors, restarts, actual ID reuse or network operations outside the tested IPv4 TCP path.

## Release and verification

The [launch record](start.txt) covers the pilot, control plane and worker A. The controller restored [QCPU settings](restored.json) after P-040 and [released](power.json) those three VMs. The [independent check](release.json) at 2026-12-15T21:39:48 UTC found all four CPU VMs deallocated. No H100 was visible in the accessible subscription. None was requested or used. The compute estimate is USD 0.55 at the archived 9 December reference rates, excluding storage, discounts and network. Actual billing was unavailable.

The [publication history](publications.txt) records verified pushes before the closing commit. Each slot is sealed after export and idle checks. Analysis can be replayed without Azure with Go 1.27.5, Python 3.10.12 and Matplotlib 3.10.9 on Linux amd64. From the repository root run

```sh
bash campaigns/r1-r2-cpu-v2-20261209/experiments/P/P00-R2-20261215/verify_all.sh
```
