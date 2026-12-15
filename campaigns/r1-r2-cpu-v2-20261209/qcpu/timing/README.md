# QCPU timing • TQ1 • Azure private subnet, 15 December 2026

**Decision.** Common-node timing met the engineering budgets on this lab. The 50 ms pilot-to-peer budget passed in every phase. The 2 ms budget did not. Use same-node monotonic timestamps for close ordering and retain an indeterminate category across hosts. No formal experiment ran. The author accepted the functional qualification separately. TQ1 does not authorize another experiment.

The [plan](plan.md), [protocol hashes](protocols.json), [collection driver](collect.py), [node instrumentation](node.py) and [validation](validate.py) were published before startup at 17ae144d26a5c24cc7385f70ddbc57737bbf1dbd. This is one ordered calibration session, not a randomized comparison of workload effects. The thresholds are resolution budgets selected for this qualification. They are not observed application latencies or performance targets.

## Decisions for subsequent protocols

| Protocol | Resolution and decision | Required treatment |
| --- | --- | --- |
| R1.3 | Startup attempts every 20 ms, 2 ms budget. Revocation and verifier grid every 500 ms, 50 ms budget. | Timestamp cgroup creation, provisional denial, activation, launcher exit, release and call start on one worker clock. Use IDs for server effects. A remote arrival cannot resolve a close local race. Use bounded cross-host propagation for revocation. |
| R2.8 | 20 ms attempts and shortest nonzero delay 50 ms. Local 2 ms timing passed. General cross-host 2 ms ordering failed. | Classify by local attempt start relative to actual activation on the same cgroup. Preserve ambiguous outcomes and scheduling overruns. Never substitute readiness or a server timestamp. |
| R2.9 | 100 ms launcher poll. Local 10 ms cadence and 1 ms timestamp budgets passed on these hosts. | Recheck the required 2-vCPU target before use. The workers here had eight vCPUs. Keep creation, start, readiness, first check and release on a common worker clock. Preserve total margin when only the first-check time is absent. Do not infer the decomposition. |
| R2.11 | 500 ms sampling, 50 ms uncertainty budget. All pilot paths met the budget. | Distinguish API host timing from API object or watch timestamps. Use fresh bounds for request, API acknowledgement, observation, node detection, local invalidation, verifier receipt and verdict. Require the lower duration bound to cover 10 s for a durable refusal, plus independent effect coverage. Preserve 30 s publication and integer-second freshness semantics. Values on both sides of the 15/16 s boundary remain indeterminate. |

For a comparison between two non-pilot hosts, each gets half the width budget and the combined interval must also pass. Four individual intervals exceeded 25 ms. Passing a phase does not qualify every comparison. No 2-vCPU VM was provisioned, and no startup, revocation or application benchmark was performed.

## Results

The pilot initiated every timed UDP exchange on the private Azure network. The control-plane VM represents the API host clock. The pilot represents client and verifier. External SSH commands handled setup, sequencing and export only. Workstation time was excluded from measurement calculations. The [December 9 source](../../scripts/probe_private_clocks.py) ran unchanged with an extra pair of readings appended to its clock function. The [original replay](../../scripts/replay_private_clocks.py) ran on the pilot for each of ten closed segments and agreed with offline replay. The actual phase is the filename and phase field. The legacy before_workload flag only records whether synthetic load was active and cannot distinguish before from after.

All **16,560 of 16,560 requests** were observed. Each path contributed 120 requests in each edge phase and 2,520 per middle phase. Middle spans were 130.645–130.725 s. The [full table](analysis/paths.csv) includes every before, during and after phase. The table below reports the full pilot interval width, in milliseconds, for the two middle phases.

| Peer | Idle p50 | Idle p99 | Loaded p50 | Loaded p99 | Largest across all phases |
| --- | ---: | ---: | ---: | ---: | ---: |
| API host | 0.280 | 8.435 | 0.241 | 8.489 | 25.123 |
| Worker A | 0.163 | 6.970 | 0.121 | 6.520 | 35.484 |
| Worker B | 0.209 | 7.861 | 0.128 | 7.216 | 22.565 |

![Private pilot interval distributions at rest and under bounded CPU pressure](intervals.png)

| Full width budget | Path–phase combinations meeting 99% coverage | Individual exchanges over budget |
| --- | ---: | ---: |
| 1 ms | 0/18 | 676 |
| 2 ms | 1/18 | 549 |
| 5 ms | 3/18 | 280 |
| 10 ms | 17/18 | 71 |
| 25 ms | 18/18 | 4 |
| 50 ms | 18/18 | 0 |

Only worker A before the idle block passed at 2 ms. Worker B before the idle block failed at 10 ms. No observation was filtered on delay. Percentiles use nearest ranks. The tails show why a single minimum cannot calibrate unrelated events.

**Local clocks.** All 24 host–phase combinations passed the local read, timer and stability gates. Across 57,751 scheduled observations on a 20 ms grid, 54 wake-ups were over 2 ms late and none missed a full slot. The largest per-phase p99 read span was 21.33 µs. One individual span exceeded 1 ms on the API host under load. The largest p99 wake-up delay was 1.476 ms and the maximum was 6.684 ms. A reported 1 ns clock resolution does not establish nanosecond accuracy. These readings measure instrumentation and scheduling, not application processing. See [local observations](analysis/local.csv) and [all local statistics](analysis/local.json).

**Load and stability.** Background CPU busy percentages on pilot, API host, A and B were 0.381, 3.920, 1.012 and 0.538. With low-priority bounded CPU loops they were 50.594, 29.035, 75.411 and 75.463. Each [contrast](analysis/contrast.json) exceeded ten percentage points. CPU busy excludes idle and I/O wait over sampled aggregate jiffy deltas. The underlying cluster remained active in both conditions. No production workload equivalence is assumed.

[Initial startup](records/startup.log) reported unsynchronized clocks. All four hosts reached synchronized state before the first timed block. Phase boundaries remained synchronized, with the same boot and increasing local monotonic readings. No adjacent monitored UTC versus monotonic step exceeded the 1 ms criterion after read uncertainty. Over roughly 301 s per VM, each endpoint change interval for realtime minus monotonic was inside ±5 µs. Raw minus monotonic changed at approximately −10.94, −5.74, −7.37 and −5.74 ppm respectively. These are relative readings, not oscillator errors against a traceable standard. The first-to-last remote monotonic offset change intervals exclude zero on both workers. Reusing an initial offset for later events is unjustified. [Stability calculations](analysis/stability.json) retain the gaps between phases.

[Supplemental Chrony snapshots](records/tracking/) started during the idle middle phase, after the first timed observations. All 236 returned normal leap status. They give a local synchronization diagnostic only. The scheduled endpoint checks and local UTC/monotonic pairs cover all six phases. No wall clock was adjusted by the experiment. No absolute UTC accuracy claim follows. The previous WSL discrepancy was not applied to Azure.

## Uncertainty and raw data

For every request the [event ledger](analysis/events.csv.gz) records a unique phase, peer, segment, burst and sample. Append t2 or t3 to identify either remote marker. Both are causally enclosed by pilot monotonic readings t1 and t4. Thus there are 33,120 remote marker bounds, two per request sharing one enclosing interval. The ledger contains both marker readings and offset intervals [x−t4, x−t1] for each. The conservative full width t4−t1 includes remote service. ceil_half_ns is the rounded-up midpoint error bound. These are operational bounds on the pilot clock, not one-way network delays or confidence intervals.

For later comparisons, use [bounds.py](bounds.py) on a continuous, single-host and single-boot stream with local capture error included. A separate event outside an exchange requires anchors on both sides. No extrapolation is allowed. Subtract intervals on the pilot domain, never raw timestamps on two hosts. If the width exceeds budget, a bound is missing or a threshold is inside the result, withhold the ordering. The burst gaps do not support arbitrary fine-grained interpolation. New trials require fresh before, during and after checks and an uncertainty record for each event used in a claim.

The [9 December reference](../../azure/qualification-20261209/protected-load-20261209T2108Z/private-clock-brackets.json) replay matched the archived summary byte for byte. Its 24 samples per peer yielded minimum monotonic offset widths of 136.309, 140.907 and 124.766 µs for the API host, A and B. Recomputing full causal widths on the same records gave maxima of 1.876, 2.568 and 7.386 ms. See [historical replay](analysis/december09.json). Those records are separate and do not enter the current denominators.

[Raw files](raw/) are losslessly compressed with a [ledger of original byte hashes](raw/uncompressed.sha256). The 65 files contain host metadata, 24 monitor streams, 30 exchange streams and ten on-pilot summaries. Monitor m and end bracket UTC u and raw r, all in ns. due is a local scheduled deadline. The [supplemental probe](tracking.py) retains numeric tracking fields and status, excluding source identity. The [validation export](records/validated.json) was produced before release. [All four VMs were confirmed deallocated](records/power.json) by 17:28:18 UTC. Illustrative compute cost was USD 0.1636 from start requests to confirmation using [archived public rates](../../azure/preflight-20261209T110802Z/cost-scope.json). This excludes disks, network and negotiated pricing.

## Reproduce

From the repository root on Linux with Python 3.10, bash, gzip and standard GNU utilities run

```bash
bash campaigns/r1-r2-cpu-v2-20261209/qcpu/timing/reproduce.sh
```

This verifies the manifest, original bytes, control cases, historical and new pilot replays, derived intervals, local metrics and phase budgets without cloud access. The optional [figure script](figure.py) uses Matplotlib 3.10.9. The [live driver](collect.py) takes an existing private SSH config and a new export directory on a separately reserved lab. It performs no provisioning or power management. Infrastructure credentials and transport nonces are excluded.
