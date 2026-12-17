# REXT — revocation of a Pod that stays active (R2.2, cases 3 to 5): descriptive results

30 of 30 positions evaluable (30 tries, 0 retries). Per case: case3 10 of 10, case4 10 of 10, case5 10 of 10.

One row is one operation after the revocation. `refused`: EPERM and no protected effect seen outside the call; `not refused`: the operation completed with its effect. The interval is the exact 95 % interval of the proportion of Pods in which the operation was not refused (n is small: read it as a range, not as a rate).

| case | role | operation | Pods | refused | not refused | start suspended | inconclusive | not refused, 95 % interval |
|---|---|---|---:|---:|---:|---:|---:|---|
| case3 | subject | first_read | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case3 | subject | first_connect | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case4 | subject | fd_read | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case4 | subject | fd_write | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case4 | subject | fd_send | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case4 | subject | fd_recv | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case4 | control | new_read | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | control | new_connect | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | control | new_write | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | subject | udp_send | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case5 | subject | tcp6_connect | 10 | 0 | 10 | 0 | 0 | 69 % to 100 % |
| case5 | control | new_read | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | control | new_connect | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | control | new_write | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |

Revocation as seen by new connections, all evaluable Pods (min / median / max): request to first refused connection 8469 / 9228 / 9574 ms (n=30); PATCH returned after 48 / 55 / 388 ms (n=30).
Probes accepted between the request and the first refusal: min 77, median 84, max 88. After the first refusal, 0 of 300 probes were still accepted. Explicit kernel rules left after the revocation: at most 0; cgroups with deny_override set: all of them in 30 of 30 Pods.

Case 3, restarted container (Pods 10, start suspended 0): window between the first operation of the restarted container and the first refusal, read 7135 / 7570 / 8154 ms (n=10), connection 7135 / 7570 / 8154 ms (n=10); successful reads before the first refusal 275 / 293 / 316 (n=10); a new cgroup was bound in 10 Pods, with deny_override in 10.

Positions not evaluable: 0; suspended: 0; anomalies: 0; positions never started: 0.
