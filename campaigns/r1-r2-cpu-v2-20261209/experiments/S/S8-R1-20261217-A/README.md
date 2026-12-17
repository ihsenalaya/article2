# RuntimeGuard S · S8-R1-20261217-A

[Protocol](../../../protocol/S8-R1-20261217-A/README.md) · [Roster](../../../protocol/S8-R1-20261217-A/slots.csv) · [Reused starts](../../../protocol/S8-R1-20261217-A/reuse.csv)

Acquisition of the R2.8 extension: 360 new revision starts in 30 units (60 sequential starts with an injected start delay, 5 series of
10 Pods and 5 series of 50 Pods created together), plus 25 starts reused once from [S00-R4-20261216-H](../S00-R4-20261216-H/README.md).
The protocol fixes the question, the classification of every start, the tolerances and the signed-attestation rule before any formal start.

No development run, diagnostic or pilot contributes to the counts. The three calibration pilots (one delay start, one series of 10 Pods,
one series of 50 Pods) are kept in `calibration/` and are not part of the 360. A concurrent series keeps its shared records
(`records/series-*`: raw series trace, agent log follower, witness receivers, clock anchors, series level map snapshots) next to the
per-Pod archives cut from them.

Results are added to this file by the analysis after the acquisition is closed.
