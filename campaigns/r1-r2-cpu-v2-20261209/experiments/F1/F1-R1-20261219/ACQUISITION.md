# F1 | Acquisition notes

## Admission attempt 20261219T014203Z-solo

The first reservation stopped before any pilot or benchmark call. Kubernetes had reported Ready while it still exposed the previous worker boot identity. The controller saved that early view in memory. After staging, the three node hooks were present but the initial cluster identity and the live worker boot did not agree. The controller rejected admission. A new read after the stop matched the worker's current boot ID and showed the expected programs. The [hold](sessions/20261219T014203Z-solo/hold.json) and [power ledger](sessions/20261219T014203Z-solo/power.jsonl) cover this attempt. There is no measurement to include or replace.

The revised admission waits for the current host boot IDs on both Kubernetes nodes and checks the same worker agent and node state again after the baseline checks. The boot equality requirement remains in force. The workload and observer binaries, order and statistical plan are unchanged.

## Admission attempt 20261219T014626Z-solo

The second admission matched the live boot IDs but the worker's Kubernetes enrollment changed before the hook checks finished. The two enrollment records did not match. The early record was not persisted, so the precise changed field is unknown. Again the [reservation](sessions/20261219T014626Z-solo/power.jsonl) stopped before any pilot. The next controller checks for all three baseline hooks before taking the first cluster snapshot. It requires two identical complete reads of the agent identity, node and live state, three seconds apart, before admission. An incomplete pair during startup triggers another readiness check. After admission the original strict identity checks still apply.

For a documented acquisition failure the supervisor now permits up to four minutes to diagnose and explicitly confirm a retry within the reservation. It requires a recorded exclusion and the same baseline. The retry has a fresh identifier. The interval cannot extend the allocation deadline or use the reserved exit time.

## Admitted reservation 20261219T015036Z-solo

The [admission record](sessions/20261219T015036Z-solo/preflight.json) identifies the [controller revision](https://github.com/ihsenalaya/article2/tree/6dab3ad413bbc381d3ff2ae0ff0e46993194a5f9/campaigns/r1-r2-cpu-v2-20261209/experiments/F1/F1-R1-20261219), the worker boot, the target digest and cluster state. The pilot `p00-b2495693a7b4` and diagnostic `d00-91ac9fa43a78` passed before the [calibration record](sessions/20261219T015036Z-solo/calibrated.json). The first primary block started at 01:53:57 UTC and the last closed at 01:59:37 UTC on 19 December. All 30 primary blocks and the final profile `p00-50ac96f6727f` completed on that boot. No retry, exclusion or additional primary observation occurred. The 48,000 launches in the three auxiliary phases are separate from the 480,000 primary launches.

The [restoration record](sessions/20261219T015036Z-solo/restored.json) matches the saved baseline. The [power log](sessions/20261219T015036Z-solo/power.jsonl) ends with three Azure confirmations and no outstanding reservation. The [three bookings](results/reservations.csv), including the two admission holds, total 1,059.39 seconds at the recorded rate of USD 1.059 per hour for the three machines together. This gives an estimated USD 0.312 in compute charges, excluding persistent resources. Worker B stayed deallocated.

After closing the measurements we added a [descriptive check](attribution.py) that groups recorded primary events by timing window, process identity and path. This supplemental table uses the same archived bytes. It does not change eligibility, timing, denominators, contrasts or confidence limits. The first 17 generated files at [the first complete checkpoint](https://github.com/ihsenalaya/article2/tree/4a742c24fe579bb6c442c141fa1bc4fc9346ed86/campaigns/r1-r2-cpu-v2-20261209/experiments/F1/F1-R1-20261219/results) reproduced byte for byte with this extension.
