# REXT — revocation of a Pod that stays active (R2.2, cases 3 to 5): descriptive results

30 of 30 positions evaluable (31 tries, 1 retries). Per case: case3 10 of 10, case4 10 of 10, case5 10 of 10.

One row is one operation after the revocation. `refused`: EPERM and no protected effect seen outside the call; `not refused`: the operation completed with its effect. The interval is the exact 95 % interval of the proportion of Pods in which the operation was not refused (n is small: read it as a range, not as a rate).

| case | role | operation | Pods | refused | not refused | start suspended | inconclusive | not refused, 95 % interval |
|---|---|---|---:|---:|---:|---:|---:|---|
| case3 | subject | first_read | 10 | 0 | 0 | 10 | 0 | 0 % to 31 % |
| case3 | subject | first_connect | 10 | 0 | 0 | 10 | 0 | 0 % to 31 % |
| case4 | subject | fd_read | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | subject | fd_write | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | subject | fd_send | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | subject | fd_recv | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | control | new_read | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | control | new_connect | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case4 | control | new_write | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | subject | udp_send | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | subject | tcp6_connect | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | control | new_read | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | control | new_connect | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |
| case5 | control | new_write | 10 | 10 | 0 | 0 | 0 | 0 % to 31 % |

Revocation as seen by new connections, all evaluable Pods (min / median / max): request to first refused connection 8037 / 8862 / 9376 ms (n=30); PATCH returned after 40 / 46 / 57 ms (n=30).
Probes accepted between the request and the first refusal: min 75, median 83, max 87. After the first refusal, 0 of 300 probes were still accepted. Explicit kernel rules left after the revocation: at most 0; cgroups with deny_override set: all of them in 30 of 30 Pods.

Case 3, restarted container (Pods 10, start suspended 10): window between the first operation of the restarted container and the first refusal, read n/a, connection n/a; successful reads before the first refusal n/a; a new cgroup was bound in 0 Pods, with deny_override in 0.

Signed report that says revoked, collected and verified by the external verifier before the cleanup: 30 of 30 Pods; first seen after the request (min / median / max): 18281 / 28606 / 39354 ms (n=30); `revokedAt` after the request: 7124 / 7950 / 8409 ms (n=30). The verifier returned `valid` in 0 Pods and `authorized_and_compliant` false in 30; the only failed check was `policy-generation` (revocation advances the generation of the policy) in 30.
Startup gate: the first start was released by the agent in 30 of 30 Pods. Case 3 restarts: 10 provisional denials of a new cgroup, 0 of them released; the wrapper injected the hook for 10 restarted containers; the kubelet reported a hook start error for 10.

Positions not evaluable: 0; suspended: 0; anomalies: 0; positions never started: 0.
