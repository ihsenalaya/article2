# P1-B · Post-admission evidence for the enriched P1 control

**Finding.** In [the ordinary case 3 run](../E10-owner-P1/03/review.json),
RuntimeGuard continued to issue signed reports after the protected launch.
The key service granted the first batch under report T35. A later report,
T45, was valid and conformant while its authorization state was revoked.
The application produced ten verified outputs. No separate remote command
was part of this workload. Whether another command would have been admitted
or blocked remains unmeasured.

This is a retrospective analysis of one existing H100 acquisition on
19 December 2026. It adds zero trials, reservations and API requests.
The original [P1 specification](../../../protocol/E10-owner-P1/PROTOCOL.md),
[P9 session](../E10-owner-P1/P9-session.json), enriched generation 2 policy
and [extension preparation](preparation.json) are unchanged.
The [redacted observations](P1-B.json) preserve both unmeasured fields as null.

## What was observed

| UTC | Source | Observation |
|---|---|---|
| 10:41:39 | Controller | Protected launch recorded |
| 10:42:41 | T35 issued | Valid, authorized and conformant report bound to lot 1 |
| 10:42:46 | Controller and guarded lot receipt | One key delivery recorded for lot 1 |
| 10:42:55 | T42 issued | Report for the verified result, following the prior observation T41 |
| 10:42:56 | Controller | Result verification recorded |
| 10:43:00 | Signed revocation time in T45 | Authorization revoked |
| 10:43:01 | T45 issued | Valid report, conformant status, authorization no longer active |
| 10:43:15 | Controller | Termination confirmed |

The controller recorded the lot grant 67 seconds after its launch marker.
This interval describes the controller log. It is not a measurement of
latency at the kernel or of the exact instant of key release. Of the 45
reports with receipts, 41 bear an issue time strictly later than the
controller's launch marker. The first 40 of those were authorized, and
the last was revoked. T4 shares the launch marker's second and is excluded
from that comparison.

## Evidence checks

The original restricted replay reproduced the approved case and its
guarded delivery. The extension matched all 518 files listed in the
original evidence index. It verified the 45 consecutive reports T1–T45
with the pinned P1 verifier, enrollment, policy and 15-second validity
checks. Each report refers to the same decision, policy, generation, Pod,
cgroup, enrollment, monitor and hook set. Each previous digest was checked
against the preceding signed payload digest. T46 and T47 are archived
without individual verification receipts and excluded from this series.

The verifier's evaluation time and the controller's receipt storage time
were equal to the second for 44 reports. T17 was evaluated at 10:42:06
and stored at 10:42:07. The private replay matched the complete original
verdict at evaluation and rechecked eligibility at storage. Both decisions
agreed. Across the 45 receipts the largest observed age at evaluation was
five seconds.

T35 matches the native report hash in the guarded receipt and published
workload. T42 binds the verified result. At T45 the verifier returned
`valid=true` and `authorized_and_compliant=false`. These fields answer
different questions. The first validates the report. The second requires
current authorization as well as compliance. There was no second key
request, so this run measures no post-revocation refusal or interruption
of ongoing CUDA work.

## Independent execution observer

The [kernel observer](../../../protocol/E10-owner-P1/observer/verify.py)
recorded 184 events with zero reported drops and confirmed withdrawal.
There were 63 successful exec events across 60 distinct numeric process IDs
and 121 task exits. The initial dispatch accounted for one exec. The
remaining 62 successful events belong to the observed cgroup. The records
do not establish the requester or the parent process of each event.

| Seconds since first observed exec | 0–10 | 10–20 | 20–30 | 30–40 | 40–50 | 50–60 |
|---|---:|---:|---:|---:|---:|---:|
| Successful executions | 4 | 4 | 1 | 24 | 19 | 11 |

Bins include the lower bound. The last exec was 51.800 seconds after
the first. The leader exited 86.809 seconds after the first. The remaining
interval up to the end of observation contained zero successful execs.
These intervals use the kernel's monotonic clock. No offset to UTC is
assumed.

The [agent counter](../../../../../ebpf-agent/cmd/agent/main.go) reached
66 allowed exec checks, with zero denials recorded. The [LSM
hook](../../../../../ebpf-agent/bpf/agent.bpf.c) counts policy decisions.
The [independent observer](../../../protocol/E10-owner-P1/observer/kernel.go)
counts successful executions. No event-by-event mapping is available.
The difference of three cannot establish three denials, three additional
commands, or lost records. Neither counter identifies a Kubernetes caller.

## Reproduction and limits

From the repository root with Python 3.12 and cryptography, run

```sh
p=campaigns/r1-r2-cpu-v2-20261209/protocol/E10-owner-P1-extensions
python3 -B "$p/post_admission.py"
(cd "$p" && python3 -B -m unittest -q test_post_admission)
```

The [public checker](../../../protocol/E10-owner-P1-extensions/post_admission.py)
validates the parent commitments, report order, clocks, recorded eligibility,
counter arithmetic, lot and result links, and [file hashes](P1-B-checksums.json).
The checksums detect changes relative to this publication. Independent
verification of the signatures, full ledger, observer events and device
attribution requires the restricted originals. The private
[projection](../../../protocol/E10-owner-P1-extensions/project_post.py)
applies to the exact P9 case 3 archive after the original private replay.
It performs no operations against a cluster. GPU attribution still depends
on host observations.

**Scope for the article.** This case documents continuing runtime evidence
and a guarded delivery after an approved launch. It does not establish
per-command reauthorization or a Kubernetes remote execution decision.
