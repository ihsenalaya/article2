# REXT-R2-20261217-A — revocation of a Pod that stays active, cases 3 to 5 (R2.2)

**Status: complete (17 December 2026).** 30 of 30 Pods evaluable (ten per case, ten blocks of three), no retry, no hold, no anomaly. Descriptive results only.

* [Protocol](../../../protocol/REXT-R2-20261217-A/README.md) and [Amendment 1](../../../protocol/REXT-R2-20261217-A/AMENDMENT-1.md) · [Slot order](../../../protocol/REXT-R2-20261217-A/slots.csv)
* [Independent review](../../../review/REXT/REXT-REVIEW-20261217-A/README.md): every Pod derived again from its raw archive, 0 disagreement with this analysis.
* Results: [report/table.md](report/table.md), [by operation](report/by_operation.csv), [every operation](report/operations.csv), [revocation timing](report/revocation.csv), [case 3 windows](report/case3_window.csv), [report/results.json](report/results.json).
* Raw archives: [records/](records/) (one sealed folder per Pod), [ledger](ledger.jsonl), [classifications and audits](analysis/), [calibration](calibration/pilots.json). [Tooling](tooling/), [tests](tests.log).

## What was measured

One fixed signed decision (enforce, default deny; the client, one readable file, three writable files, the pilot VM on TCP 32201 and 32207) was revoked by status (`decision: revoked`) while the Pod stayed active, on the
revision build (commit `5161f7c6`), with one agent configuration (`--poll-interval=10000ms --watch-revocation=true`). Before each revocation every operation of the case succeeded with its witness
(30 of 30 Pods). After the revocation:

| case | operation | Pods | refused | not refused | not refused, exact 95 % interval |
|---|---|---:|---:|---:|---|
| 3 · restart of the container | first read of the restarted container | 10 | 0 | 10 | 69 % to 100 % |
| 3 · restart of the container | first connection of the restarted container | 10 | 0 | 10 | 69 % to 100 % |
| 4 · descriptors opened before | read on an open file | 10 | 0 | 10 | 69 % to 100 % |
| 4 · descriptors opened before | write on an open file | 10 | 0 | 10 | 69 % to 100 % |
| 4 · descriptors opened before | send on an established TCP connection | 10 | 0 | 10 | 69 % to 100 % |
| 4 · descriptors opened before | receive on an established TCP connection | 10 | 0 | 10 | 69 % to 100 % |
| 5 · IPv6 and UDP | UDP datagram sent without `connect()` | 10 | 0 | 10 | 69 % to 100 % |
| 5 · IPv6 and UDP | new IPv6 TCP connection | 10 | 0 | 10 | 69 % to 100 % |
| controls (cases 4 and 5 pooled) | new read, new IPv4 connection, new write | 20 each | 20 each | 0 | 0 % to 17 % (0 % to 31 % per case, see table.md) |

"Refused" is `EPERM` with the protected effect absent outside the call; "not refused" is a completed operation with its effect seen outside the call (bytes read, marker in the file on the node, receipt at the pilot's
server, bytes received from the push server, accept by the listener inside the Pod). No operation was inconclusive; no container start was suspended.

**What the results say, and only that.** On this build and this agent configuration, the three new-operation hooks refuse new reads, writes and IPv4 connections after the revocation (20 of 20 Pods in every control), and
no refusal was seen for any of the operations R2.2 asks about in cases 3, 4 and 5, in any of the ten Pods of each case:

* **Descriptors (case 4).** Reads, writes, sends and receives on descriptors opened before the revocation went on working. This matches the code: the build has no `file_permission`, `socket_sendmsg` or `socket_recvmsg` hook.
* **IPv6 and UDP (case 5).** A UDP datagram sent without `connect()` and a new IPv6 TCP connection were not refused, and the datagram was received by the pilot's server (10 of 10). This matches the code: no UDP or IPv6 hook.
* **Restart (case 3).** In all ten Pods the restarted container, in the same Pod (same UID, new container), ran its first covered operations successfully: its new cgroup was bound to the revoked state only after a window of 7.1 to 8.2 s
  (median 7.6 s) from its first log line, during which it performed 275 to 316 successful reads and the same number of connections (median 293). After that, every attempt was refused (at least 40 consecutive refusals per Pod). The
  new cgroup carried `deny_override` in 10 of 10 Pods. The R2.2 criterion for case 3 ("the revoked state is bound to the new cgroup before any covered operation") is therefore **not met** on this build and configuration; the cause is not
  isolated in this series (the agent's 10 s discovery interval is a candidate, untested).

Revocation as seen by new IPv4 connections (30 Pods): the first refused connection came 8.5 to 9.6 s after the request (median 9.2 s); the PATCH itself returned in 48 to 388 ms (median 55 ms); 77 to 88 probes (100 ms apart) were
still accepted between the request and the first refusal; after the first refusal **0 of 300** further probes were accepted; no explicit kernel rule was left after the revocation and every cgroup of every Pod carried `deny_override`.
This 9 s delay is for revocation by status with this agent configuration; the series R measured the deletion path (7 to 67 ms with watch) and the two must not be pooled.

## Not performed ("non réalisé")

The audit-mode agent; other agent configurations (so the windows above say nothing about other polling or discovery intervals); revocation by deletion (series R); the signed report T (status trials of P); datagram reception
(`recvfrom`); IPv6 destinations outside the Pod (the VNet has no IPv6 path to the pilot: the IPv6 receiver is inside the Pod, so it is not independent of the Pod, unlike the IPv4 and UDP receivers); the effect on a GPU workload.
No hypothesis test was made and nothing is extrapolated beyond these 30 Pods.

## Run, cost and disclosures

* Lease 15:20:40Z to 15:49:39Z (1 936 s, about 0.57 USD); three calibration Pods (EP-01..03, evaluable, not counted) 15:23–15:26Z; the 30 formal Pods 15:26:00Z to 15:49:11Z (38 to 54 s per Pod, median 42 s). Cumulative campaign
  allowance after this series: 41 094 s of 60 h, 12.09 USD of 70 USD. The four machines were confirmed `PowerState/deallocated` after the release.
* **First launch attempt (15:16Z), no measurement.** It stopped at admission (`host service horizon too short`: the host clock service had 8 057 s left, less than the 9 000 s first reserved). No lease was opened, no allocation was
  recorded, no machine was started. The guard and the sentinel of that attempt were stopped by their owner, the reservation was reduced to 6 000 s before any slot ([Amendment 1](../../../protocol/REXT-R2-20261217-A/AMENDMENT-1.md);
  the 30 Pods, design and criteria did not change), the freeze was redone, and the series was launched again at 15:20Z. The stale `before.json` of the first attempt was kept aside by its owner as `before-attempt1.json` in the private folder.
* **Development session** (14:48–15:04Z), one Pod per case plus two earlier tries, not counted and not published; six tooling defects were found and fixed, among them a stop guard that started six minutes late (see the protocol). The development
  Pods showed the same qualitative behaviour as the formal ones.
* The probes are 100 ms apart, so the delay to the first refused connection has a resolution of 100 ms.

## Reproduce

`python3 -B report/eanalyze.py` from this folder rewrites `report/`; the independent derivation is `python3 -B check.py --complete results` in the review folder. Tests: `python3 -B -m unittest discover` here (25 tests) and in `tooling/` (25 tests), `report/test_eanalyze.py`
(4 tests) and the review's `test_check.py` (7 tests).
