# QCPU timing limitation and analysis rule

**Observed during the publication check on 15 December 2026.** The writer ran on the local WSL host. At minute 32, the realtime duration from sample 0 was 1,925.371751586 s and the monotonic duration was 1,920.050435263 s. Their difference was +5.321316323 s. The [full series](clocks.json) gives the cumulative difference for every minute in nanoseconds. The [analysis](clocks.py) uses the recorded pairs without any rescaling.

For sample i the reported difference is

```text
D(i) = (utc_ns[i] - utc_ns[0]) - (elapsed_ns[i] - elapsed_ns[0])
```

The sign indicates that the realtime interval is longer. Dividing the final difference by the monotonic interval gives a descriptive relative difference for this session. It does not identify which clock is accurate. The writer read UTC just after monotonic time. The primary samples do not individually bracket read latency.

After noticing the discrepancy we took [three supplemental samples](clock-controls.jsonl) using a [separate probe](clock-controls.py) on the same host. A pair of monotonic reads brackets each realtime and raw monotonic reading. The interval between the first and last samples was 120.414072607 s on realtime and 120.395075442 s on the raw monotonic clock. The bracketing monotonic reads give 120.077096885 to 120.077207733 s. This diagnostic was added during the session. It is not an independent time reference. We have no basis for attributing the difference to one clock, a particular software component or any Azure node.

## Effect on the reported results

- The writer uses the local monotonic clock for scheduling and UTC for the remote confirmation log. Report both elapsed durations and the actual UTC receipt intervals. The receipt timestamps are the writer's confirmation times at whole-second precision. They are not timestamps issued by GitHub. Timing discrepancies must remain visible even if the publication criteria pass.
- The lock outcome depends on program identity, link presence, return status and an event in the same guest. It uses no subtraction between guest and writer clocks. The Azure replay compares signed content at the recorded verification second. Neither outcome demonstrates cross-host timing accuracy. Preserve all earlier classifications.
- The previous [Azure check](../cloud/README.md) measured request brackets with widths of about 195 to 286 ms. Those brackets do not establish clock accuracy for a different session. Do not copy the local writer's relative difference into an Azure correction or use it to realign receipts.

## Decision rule for subsequent measurements

1. Preserve raw timestamps, host identity, boot identity, units and clock ID at both endpoints. Keep publication timing separate from experimental timing. For a duration on one host, use one continuous monotonic clock and check its stability against the precision required by the protocol. Avoid subtracting timestamps from different clock domains.
2. Before and after a timed block, collect private-subnet timestamp exchanges between the pilot and each relevant worker. For a long block also sample during it. Retain the exchange records, missed responses, clock changes and uncertainty. The existing [probe](../../scripts/probe_private_clocks.py) and [bracket analysis](../../scripts/replay_private_clocks.py) provide inputs. Endpoints alone do not guarantee stability between samples. If a valid bound for the event cannot be justified, withhold the point estimate and classify cross-host order as indeterminate.
3. For comparable timestamps A and B on different hosts, let [L,U] bound the clock offset of B's host minus A's host at the event, and E cover additional bounded measurement error. The possible elapsed interval is [B − A − U − E, B − A − L + E]. [cross_host_interval](clocks.py) returns the interval and a strict order only if it excludes zero. When a protocol threshold lies inside the interval, preserve the observation and mark that comparison indeterminate. Do not force negative intervals to zero or assign missing endpoints.
4. Keep indeterminate counts in the denominator report. Separate timing exclusions from enforcement and signature outcomes. Before a latency claim, record the required resolution and compare it with the measured uncertainty. Requalify the affected clocks after a boot, clock discontinuity or environment change. No automatic calibration or retroactive change was applied.
