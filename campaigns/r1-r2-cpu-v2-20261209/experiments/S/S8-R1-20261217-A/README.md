# RuntimeGuard S · S8-R1-20261217-A

[Protocol](../../../protocol/S8-R1-20261217-A/README.md) · [Roster](../../../protocol/S8-R1-20261217-A/slots.csv) · [Reused starts](../../../protocol/S8-R1-20261217-A/reuse.csv)

Acquisition of the R2.8 extension: 360 new revision starts in 30 units (60 sequential starts with an injected start delay, 5 series of
10 Pods and 5 series of 50 Pods created together), plus 25 starts reused once from [S00-R4-20261216-H](../S00-R4-20261216-H/README.md).
The protocol fixes the question, the classification of every start, the tolerances and the signed-attestation rule before any formal start.

No development run, diagnostic or pilot contributes to the counts. The three calibration pilots (one delay start, one series of 10 Pods,
one series of 50 Pods) are kept in `calibration/` and are not part of the 360. A concurrent series keeps its shared records
(`records/series-*`: raw series trace, agent log follower, witness receivers, clock anchors, series level map snapshots) next to the
per-Pod archives cut from them.

The combined result of A (units D-01..D-17), B and C is in [S8-R1-20261217-C](../S8-R1-20261217-C/README.md#result--r28-extension-series-a-units-d-01d-17-b-c-and-25-reused-starts).

## Outcome · held at unit D-18 (see [incident](incident.json))

The series ran 54 starts and was held at S8-054 (unit D-18). Units D-01..D-17 are complete: 51 sequential starts (17 per delay), all
evaluable, none with a forbidden receipt before activation. Unit D-18 produced two further evaluable starts without effect (S8-052,
S8-053) and the held start S8-054 (unclassified: the agent log archived for it lacked the `startup provisional` record because the kubelet
rotated the container log mid-start). The continuation is [S8-R1-20261217-B](../S8-R1-20261217-B/README.md), which re-runs D-18 and the concurrent series.
