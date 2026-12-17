# REXT independent review — corrected build (series B), revocation of a Pod that stays active, cases 3 to 5 (R2.2)

This package re-derives every indicator of the REXT series [REXT-R2-20261217-B](../../../experiments/REXT/REXT-R2-20261217-B/README.md) from the raw archive of each try, without importing any code of the acquisition,
the audit or the classification (`check.py` reads files and the Python standard library only).

## What is recomputed for every evaluable try

The integrity of the sealed archive and its ledger events; the shape of the roster (30 positions, ten per case, each block holds the three cases once); that the Pod, its node and, for cases 4 and 5, its container did not change;
that the applied policy is the archived policy and that the kernel rule tables hold exactly the entries the documented loader semantics imply (FNV-1a 64 of the path bytes, raw little-endian IPv4 with the port); that every baseline
operation succeeded with its witness; the first refused new connection after the revocation request and its delay, the probes accepted before and after it, the explicit rules left and `deny_override`; the observed verdict of
every operation after the revocation from its return code and a witness seen outside the call. New in B:

* **startup gate**: the first container start of the Pod has a provisional denial in the agent log, before the revocation request, and a reply with `sent=true`;
* **case 3**: either the restarted container ran (and then a gate reply exists for its new cgroup) or its start was held (a provisional denial of a new cgroup, no reply, the new cgroup bound with `deny_override`, the container
  `waiting` with `RunContainerError`/`CreateContainerError`/`CrashLoopBackOff`); anything else is a problem;
* **signed report**: `T-revoked.json` is signed (ed25519), real, revoked and bound to the Pod; bound to the decision and policy hashes that were active; the verifier's verdict (unprivileged user) says not authorized and the only failed
  check is `policy-generation`, with the generation of the revoked policy; `revokedAt` falls within 30 s after the request; its timings agree with `report/reports.csv`.

The result is compared with the series' own `report/` files.

## Result

30 of 30 positions evaluable (31 tries; XT-004 was not evaluable and was redone as XT-004-r2). Problems found (disagreement with the acquisition, unexplained error, missing witness): **0**. Subject operations *not refused*: **0**
(cases 4 and 5: fd read, write, send, receive, UDP without `connect()` and new IPv6 connection refused in 10 of 10 Pods each; case 3: start held in 10 of 10 Pods; controls refused in 20 of 20). After the first refused
connection 0 probes were accepted. Signed revoked reports collected in 30 of 30 Pods, the only failed check being `policy-generation`.

| file | content |
|---|---|
| `results/operations.csv` | the operations as derived by the review |
| `results/revocation.csv` | delay to the first refused connection, probes accepted, rules left, `deny_override`, per Pod |
| `results/reports.csv` | the signed revoked report of every Pod, as re-read |
| `results/summary.json` | counts per case and operation, case 3, problems (empty) |
| `regression.txt` | the 12 synthetic tests of the checker (the 7 of series A, adapted, plus: a held start; a held start that has a gate reply is a problem; a first start without a reply is a problem; an unrevoked or unsigned report is a problem; another failed check than the generation is a problem) |

## Reproduce

`python3 -B check.py --complete results` in this folder (a few seconds), then compare `results/SHA256SUMS`. The tests: `python3 -B test_check.py`.
