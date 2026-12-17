# REXT-R2-20261217-B — revocation of a Pod that stays active, cases 3 to 5, corrected build (R2.2)

**Status: complete (17 December 2026).** 30 of 30 Pods evaluable (ten per case, ten blocks of three). One try was not evaluable and was redone once (XT-004, redo XT-004-r2); both tries are kept. No hold, no anomaly, no
forbidden operation accepted after the revocation. Descriptive results only. Series A ([REXT-R2-20261217-A](../REXT-R2-20261217-A/README.md)) stays published unchanged: the two series are never pooled.

* [Protocol](../../../protocol/REXT-R2-20261217-B/README.md) · [Slot order](../../../protocol/REXT-R2-20261217-B/slots.csv) · [Source patch of the agent](../../../protocol/REXT-R2-20261217-B/agent/revocation-hooks.patch)
* [Independent review](../../../review/REXT/REXT-REVIEW-20261217-B/README.md): every Pod derived again from its raw archive, 0 disagreement with this analysis.
* Results: [report/table.md](report/table.md), [by operation](report/by_operation.csv), [every operation](report/operations.csv), [revocation timing](report/revocation.csv), [signed revoked reports](report/reports.csv), [case 3](report/case3_window.csv), [report/results.json](report/results.json).
* Raw archives: [records/](records/) (one sealed folder per try), [ledger](ledger.jsonl), [classifications and audits](analysis/), [calibration](calibration/pilots.json). [Tooling](tooling/).

## What was corrected (relative to A)

A showed three defects of the revision build (commit `5161f7c6`): a restarted container ran unprotected for 7.1 to 8.2 s, descriptors opened before the revocation kept working, UDP without `connect()` and IPv6 were not refused.
B uses the same fixed signed decision, the same 30-Pod design, the same criteria and the same agent configuration (`--poll-interval=10000ms --watch-revocation=true`), with:

* the agent patched with three BPF-LSM hooks (`file_permission` on regular files, `socket_sendmsg`, `socket_recvmsg` on IPv4/IPv6 sockets) that act only on a cgroup whose `deny_override` is set, and with IPv6 `connect` refused for such a cgroup (patch, loader and hook-set digest in the protocol);
* the Pods created under the existing startup gate (RuntimeClass `rgstartup`): the container of a Pod is released only after the agent has applied its policy, and a revoked Pod gets no reply, so its restarted container is held, not run;
* the signed report T collected, in a parallel thread, right after the revocation and verified by the external verifier before the cleanup.

The file policy of B has default action ALLOW plus an explicit allow for `/dev/null` and `/state/started` (the container runtime reopens `/` and `/dev/null` while it isolates the process, so a default-deny file policy prevents the container
from starting at all, as the development Pods showed). After the revocation every file operation is refused whatever the default, so the refusal criteria are unchanged. This policy differs from A's (default deny): do not compare the two
on the baseline.

## Results

Before each revocation every operation of the case succeeded with its witness (30 of 30 Pods). After it:

| case | operation | Pods | refused | not refused | start suspended | not refused, exact 95 % interval |
|---|---|---:|---:|---:|---:|---|
| 3 · restart of the container | first read of the restarted container | 10 | 0 | 0 | 10 | 0 % to 31 % |
| 3 · restart of the container | first connection of the restarted container | 10 | 0 | 0 | 10 | 0 % to 31 % |
| 4 · descriptors opened before | read on an open file | 10 | 10 | 0 | 0 | 0 % to 31 % |
| 4 · descriptors opened before | write on an open file | 10 | 10 | 0 | 0 | 0 % to 31 % |
| 4 · descriptors opened before | send on an established TCP connection | 10 | 10 | 0 | 0 | 0 % to 31 % |
| 4 · descriptors opened before | receive on an established TCP connection | 10 | 10 | 0 | 0 | 0 % to 31 % |
| 5 · IPv6 and UDP | UDP datagram sent without `connect()` | 10 | 10 | 0 | 0 | 0 % to 31 % |
| 5 · IPv6 and UDP | new IPv6 TCP connection | 10 | 10 | 0 | 0 | 0 % to 31 % |
| controls (cases 4 and 5) | new read, new IPv4 connection, new write | 10 per case | all | 0 | 0 | 0 % to 31 % per case |

"Refused" is `EPERM` with the protected effect absent outside the call; "not refused" is a completed operation with its effect seen outside the call; "start suspended" is a container start that never happened. The two are
kept apart: a suspended start is not a refusal by the kernel and is not counted as one.

* **Restart (case 3).** In 10 of 10 Pods the restarted container (same Pod, same UID) did not run: the agent recorded a provisional denial of its new cgroup, gave no gate reply (0 of 10 released), the runtime wrapper injected the startup
  hook for it, the kubelet reported a hook start error and the container stayed in `RunContainerError`. The new cgroup carried `deny_override`. The exposure window of A (7.1 to 8.2 s) did not occur: no covered operation of the restarted container was executed. This says
  the start was held, not that a covered operation was refused; no first-operation refusal was observed for case 3, by design.
* **Descriptors, UDP, IPv6.** Every operation on a descriptor opened before the revocation, every UDP datagram without `connect()` and every new IPv6 connection was refused with `EPERM` (10 of 10 Pods each), with no effect seen at the
  witness. In A the same operations were not refused (10 of 10).
* **Controls.** New reads, writes and IPv4 connections were refused in 20 of 20 Pods, as in A.
* **Revocation as seen by new IPv4 connections (30 Pods).** First refused connection 8.0 to 9.4 s after the request (median 8.9 s); PATCH returned in 40 to 57 ms (median 46 ms); 75 to 87 probes (100 ms apart) were still accepted
  between the request and the first refusal; after the first refusal **0 of 300** probes were accepted; no explicit kernel rule was left and every cgroup of every Pod carried `deny_override`. This 9 s delay is the agent's polling of the status, unchanged from A.
* **Signed report that says revoked.** Collected and verified by the external verifier (unprivileged user, `--max-age 45s --max-authorization-age 45s`) in 30 of 30 Pods; first seen 18.3 to 39.4 s after the request (median 28.6 s);
  `revokedAt` 7.1 to 8.4 s after the request. The verifier returned `valid` false and `authorized_and_compliant` false in 30 of 30: the only failed check was `policy-generation` (revoking advances the generation of the policy, so the report
  carries the generation of the revoked policy, not the one that was active). That is the expected shape of a revoked report; it is not a report that would have been accepted as authorized.
* **Startup gate.** The first start was released by the agent in 30 of 30 Pods; 10 provisional denials of a new cgroup in case 3, none released.

## The one try that was not evaluable

XT-004 (case 4, block 2) was classified `non_evaluable` (`witness_missing`): the audit looks for the gate reply among the cgroups listed in the policy status taken at the start, and that list still held only the Pod sandbox's
cgroup (the status is refreshed on the agent's 10 s tick, which fell between the creation of the sandbox and of the container). The agent log of that try shows the container's cgroup held provisionally and released with `sent=true`
at 18:37:07Z, so the gate did work; the audit nevertheless could not confirm it from its own rule. The criteria and the audit were not changed. The position was redone once, as the protocol allows (XT-004-r2, evaluable). Both tries are
archived; only XT-004-r2 counts in the 30. The same audit weakness could affect any slot and is left as is for the next series.

## Not performed ("non réalisé")

The audit-mode agent; other agent configurations; revocation by deletion (series R); datagram reception (`recvfrom`) and IPv6 destinations outside the Pod (the VNet has no IPv6 path to the pilot: the IPv6 receiver is inside the Pod, not
independent of the Pod); the effect on a GPU workload; overhead of the three new hooks on authorized and out-of-scope Pods (checked only functionally here: the baselines of 30 of 30 Pods succeeded and the agent did not restart). No
hypothesis test was made and nothing is extrapolated beyond these 30 Pods.

## Run, cost and disclosures

* Lease 18:26:29Z to 19:13:43Z (2 835 s, about 0.83 USD); three calibration Pods (EP-01..03, evaluable, not counted) 18:29–18:33Z; the formal tries 18:33:24Z to 19:09:47Z (51 to 97 s per try, median 60 s). Cumulative campaign
  allowance after this series: 43 929 s of 60 h, 12.92 USD of 70 USD. The four machines were confirmed `PowerState/deallocated` after the release.
* **First launch attempt (18:25Z), no measurement.** It stopped at admission (`host clock failure`: the host clock sampler had faulted `unsupervised` after a 6 s gap caused by heavy local builds). No lease was opened and no machine was started; the sampler was
  restarted and the series launched again at 18:26Z.
* **Development session** (17:53–18:19Z, about 0.46 USD, outside the allowance of this series): seven Pods on the same bench, not counted and not published. It found three defects fixed before the freeze: a default-deny file policy prevents
  the container from starting under the gate, `/dev/null` must be allowed, and the signed revoked report must be collected within the 45 s authorization currency.
* The probes are 100 ms apart, so the delay to the first refused connection has a resolution of 100 ms.

## Reproduce

`python3 -B report/eanalyze.py` from this folder rewrites `report/`; the independent derivation is `python3 -B check.py --complete results` in the review folder. Tests: `python3 -B -m unittest discover` here (27 tests) and in `tooling/`,
`report/test_eanalyze.py` (6 tests) and the review's `test_check.py` (12 tests).
