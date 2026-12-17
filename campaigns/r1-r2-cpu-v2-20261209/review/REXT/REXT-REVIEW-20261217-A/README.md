# REXT independent review — revocation of a Pod that stays active, cases 3 to 5 (R2.2)

This package re-derives every indicator of the REXT series [REXT-R2-20261217-A](../../../experiments/REXT/REXT-R2-20261217-A/README.md) from the raw archive of each Pod, without importing any code of the acquisition,
the audit or the classification (`check.py` reads files and the Python standard library only).

## What is recomputed for every Pod

The integrity of the sealed archive and its ledger events; the shape of the roster (30 positions, ten per case, each block holds the three cases once); that the Pod, its node and, for cases 4 and 5, its container did not
change, and that for case 3 the container restarted inside the same Pod with the same UID; that the applied policy is the archived policy and that the kernel rule tables hold exactly the entries the documented loader semantics
imply (FNV-1a 64 of the path bytes, raw little-endian IPv4 with the port); that every baseline operation succeeded with its witness; the first refused new connection after the revocation request, its delay, the probes
accepted before it and after it, the explicit rules left in the kernel and the `deny_override` flag after the revocation; the observed verdict of every operation after the revocation from its return code and a witness seen
outside the call (bytes read, marker in the file on the node, receipt at the pilot's server, bytes received from the push server, accept at the listener inside the Pod); for case 3 the first attempts, the window, the
successes before the first refusal and the new cgroup of the restarted container, from the container log, the receipts and the kernel maps. The result is compared with the series' own `report/` files.

## Result

30 of 30 positions evaluable. Problems found (disagreement with the acquisition, unexplained error, missing witness): **0**. `check.py --complete` exits 0 only if every position ends evaluable and the roster is the frozen one.
Cases 3, 4 and 5: every subject operation was *not refused* in 10 of 10 Pods (first read and first connection of the restarted container; read, write, send, receive on descriptors opened before; UDP datagram without
`connect()`; new IPv6 connection); the controls (new read, new IPv4 connection, new write after the revocation) were *refused* in 20 of 20 Pods. After the first refused connection 0 probes were accepted
(summary.json: `successes_after_first_refusal` = 0). The review derives the same statuses, delays and windows as the analysis, to the millisecond.

| file | content |
|---|---|
| `results/operations.csv` | the operations as derived by the review (slot, case, role, operation, observed, status) |
| `results/revocation.csv` | delay to the first refused connection, probes accepted, rules left, `deny_override`, per Pod |
| `results/summary.json` | counts per case and operation, case 3 windows, problems (empty) |
| `regression.txt` | the 7 synthetic tests of the checker (known hash values; a clean series; a refusal that is counted as a refusal; a missing witness that is a problem; a tampered archive that is found; a disagreement with the series' own analysis that is found; an incomplete roster that fails `--complete`) |

## Reproduce

From a clean clone of the branch: `python3 -B check.py --complete results` in this folder (a few seconds), then compare `results/SHA256SUMS`. The tests: `python3 -B test_check.py`.
