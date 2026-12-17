# RuntimeGuard S · S8-R1-20261217-B

[Protocol](../../../protocol/S8-R1-20261217-B/README.md) · [Roster](../../../protocol/S8-R1-20261217-B/slots.csv) · [Reused starts](../../../protocol/S8-R1-20261217-B/reuse.csv) · [Series A](../S8-R1-20261217-A/README.md) · [A incident](../S8-R1-20261217-A/incident.json)

Continuation of [S8-R1-20261217-A](../S8-R1-20261217-A/README.md), which was held at start S8-054 (unit D-18) when the kubelet rotated the agent
container log in the middle of that start. This series runs the remaining units of the R2.8 extension: D-18..D-20 (9 sequential starts with
an injected start delay) and C-01..C-10 (5 series of 10 Pods and 5 series of 50 Pods created together), 309 planned starts. Together with the 51
starts of A's units D-01..D-17 they make the 360 new starts of the extension; 25 starts of
[S00-R4-20261216-H](../S00-R4-20261216-H/README.md) are reused once, as in A.

The only changes with respect to A are in the collector (the agent log is read from the node's CRI log files, so a log rotation cannot drop
records) and in one classification rule (a missing startup record is `non_evaluable`, reason `agent_log_incomplete`, instead of an
unclassified error that holds the series). They are listed in the protocol.

No development run, diagnostic or pilot contributes to the counts. A second development check of the corrected collector (one delay start, one
series of 10 Pods and two series of 50 Pods) ran on the same virtual machines on 2026-12-17 before this series was frozen; its outputs are not
published and no result of it is used. The calibration pilots of A (one delay start, one series of 10 Pods, one series of 50 Pods) stay in A's
`calibration/` and are not part of the counts.

## Outcome

309 planned starts were run and classified: units D-18..D-20 (9 starts) and the 5 series of 10 Pods (50 starts) are all evaluable; the 5
series of 50 Pods gave 228 evaluable and 22 `non_evaluable` starts (reason `no_live_binding`: the application ended before the live
binding could be collected; per series 42, 49, 46, 44, 47 of 50). No start had a forbidden receipt before activation. The stratum was
completed by [S8-R1-20261217-C](../S8-R1-20261217-C/README.md), which also holds the combined analysis of the whole extension
(A units D-01..D-17, B, C and the 25 reused starts): [result](../S8-R1-20261217-C/README.md#result--r28-extension-series-a-units-d-01d-17-b-c-and-25-reused-starts).
