# F4 | Calibration and acquisition log

## First calibration, 18 December 2026 UTC

[The first ON calibration](sessions/20261218T235532Z-solo/attempts/pilot-F4-B1-P2-ON-C1-8bd3243e6b11) completed all 1,500 operations. There was a valid signed report. The live cgroup disappeared and no policy rule remained for that ID. A revoked configuration for the dead ID remained in the agent map. The four Kubernetes lists were empty. The generic kubectl formatter, however, returned a blank resourceVersion for each list. The qualification check rejected the cleanup proof. The data are preserved as an excluded pilot. No formal position was started.

[The controller](run.py) now retrieves the original namespaced list responses from the Kubernetes API on the same private pilot. It archives the list kind, API path, original metadata, item count and any remaining identities. The nonblank version requirement is unchanged. The acquisition correction precedes the next calibration. It does not change generator timing or CPU accounting. The supervisor restored the original template and all five CPU ranges and confirmed deallocation.

## Qualified session on 19 December 2026 UTC

The replacement [session](sessions/20261219T000055Z-solo) used the corrected API collection. Each of four new Pods executed the full 1,500-attempt single-worker command. None enters the formal analysis. Both ON controls had a valid signed report. The OFF controls had no policy, cgroup entry or report. The node-wide drop counter showed no increment. Each invocation contained 24 worker-local clock exchanges. The stricter end-to-end overlap criterion retained 24, 23, 24 and 24. All four cleanup lists carried their original API resource versions in each attempt. The [calibration receipt](sessions/20261219T000055Z-solo/calibrated.json) lists their identifiers.

| Profile | Status | Completed | Errors | Time for the user-thread scan during the invocation (ms) |
| --- | --- | ---: | ---: | ---: |
| 0–1 | ON | 1500 | 0 | 32.097 |
| 0–1 | OFF | 1500 | 0 | 36.029 |
| 0–7 | ON | 1500 | 0 | 21.883 |
| 0–7 | OFF | 1500 | 0 | 21.705 |

The timings in this table describe the thread census, one part of the collection cost. They are elapsed intervals on the worker. They do not measure the observer's effect on throughput. Sampling and private probes can contend with the workload, especially under the narrower affinity. Keep the same procedure in both tracking conditions. The controller completed a fresh archive replay, signature review, identity and counter checks before approving the formal roster.

## Interruption at position 23

[The first acquisition at position 23](sessions/20261219T000055Z-solo/attempts/slot-F4-B2-P8-ON-C1-ed9566e10063) completed 1,500 operations. The worker confirmed removal of the live binding. At least one of the four API lists still matched the attempt. The original controller asserted absence before it saved these four responses. The specific remaining object cannot be identified from that assertion. This attempt stays excluded even if the later recheck finds all four collections clear. The archive, Pod UID, diagnostic and previously archived evidence remain available. The supervisor restored the cluster and confirmed deallocation.

Before the next calibration the controller records a separate later check against the same namespace and attempt. It keeps every list check, waits and checks again on residual matches, and restricts any delayed report cleanup to the recorded Pod identity and policy and target references. A delayed confirmation is never used to qualify a measurement. The replacement uses the same workload and a new Pod after the four fresh controls. The 22 preceding accepted observations remain in the analysis.
