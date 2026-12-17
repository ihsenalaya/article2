# REXT-R2-20261217-B — revocation of a Pod that stays active, cases 3 to 5 (R2.2), corrected build

Frozen protocol of the REXT-B series. It is written before any formal slot and quoted by the analysis.

REXT-B repeats the 30 trials of REXT-R2-20261217-A (commit `0985d2a1`, kept in full and unchanged) with a corrected build, because those trials showed three
defects of the revision build. The criteria are the ones of series A; none was loosened to obtain a result.

## What series A found, and what B changes

| defect seen in A (10 Pods per case) | change in B |
|---|---|
| case 3: the restarted container ran 7.1 to 8.2 s (median 7.6 s) before its first refusal | the Pods are created under the startup gate (`runtimeClassName: rgstartup`, container `probe`); the agent denies the new cgroup before the first process runs and releases it only if its policy is active |
| case 4: read, write, send and receive on descriptors opened before the revocation were not refused (10 of 10) | new LSM programs `file_permission`, `socket_sendmsg`, `socket_recvmsg`, which refuse only in a revoked cgroup |
| case 5: a UDP datagram sent without `connect()` and a new IPv6 connection were not refused (10 of 10) | `socket_sendmsg` covers the datagram; `socket_connect` refuses an IPv6 address in a revoked cgroup |

## Question

After the decision that authorizes a Pod is revoked by status (`decision: revoked`, the decision object is kept) while the Pod stays active, which operations does the
kernel still refuse, and which does it let through? The same three situations as in A:

| case | situation | operations that are the subject of the case |
|---|---|---|
| 3 | restart of the container inside the same Pod | the first read and the first connection of the restarted container, or the suspension of its start |
| 4 | descriptors opened before the revocation | read and write on an open file, send and receive on an established TCP connection |
| 5 | IPv6 and UDP without `connect()` | a new IPv6 TCP connection and a UDP datagram sent with `sendto()` |

## The corrected build

Base: revision commit `5161f7c6979f37245fca8cea7813a7b158d8e0fa` (the build of A), the S and R instrumentation unchanged. The change is `agent/revocation-hooks.patch` (four source files)
and the regenerated eBPF object `agent/agent_x86_bpfel.o` with its Go bindings (`agent/agent_x86_bpfel.go`). The reference build of the unchanged sources reproduces the binary of A
(`cdd82d12…`) bit for bit; the corrected binary and image digests are in `oci.json`.

* `lsm_file_perm` on `file_permission`: refuses any read or write of a **regular file** (not a pipe, a tty or a unix socket) in a cgroup whose `deny_override` is set.
* `lsm_sock_send` on `socket_sendmsg` and `lsm_sock_recv` on `socket_recvmsg`: refuse any send or receive on an **AF_INET or AF_INET6 socket** in such a cgroup (TCP and UDP).
* `lsm_connect` on `socket_connect`: unchanged for IPv4; an **AF_INET6** address is refused in a revoked cgroup and ignored otherwise.
* None of the three new programs applies a policy rule, emits an event or bumps a counter. A cgroup that is not revoked, or has no configuration, is never affected. Pipes, ttys and
  unix sockets are spared on purpose: the channel of `kubectl exec` and the logs keep working.
* The hook-set digest of the evidence changes (six programs), and so do the bench checks that list the programs (`worker.py`, `policy_s.py`, `binding.py`): six programs are expected for the corrected agent, and
  three for the archived agent that the bench starts and ends with.
* The eBPF programs were loaded into the kernel verifier of the development host (Linux 6.6) and of the bench (Azure 6.8) before the series; the series does not measure the cost of the new hooks (a `file_permission` hook runs on every read and write of the node: one map lookup per call).

Not measured here, declared "non réalisé": the overhead of the new hooks; memory-mapped access to a file opened before the revocation; descriptors passed to another process; datagrams received with `recvfrom` from a new peer
beyond the `recvmsg` hook; IPv6 destinations outside the Pod; the audit-mode agent; revocation by deletion of the decision; the effect on a GPU workload.

## Design (the changes from A are marked)

* One fixed decision, mode `enforce`. Default action deny for programs and IPv4 connections. **Default action for files: allow (A: deny).** Reason, found in the development session: with the startup gate
  the container is released as soon as its policy is active, and the container runtime then opens `/` and `/dev/null` inside the container cgroup while it isolates the process; a default-deny file policy refuses
  these opens and the container never starts (`error jailing process inside rootfs: open /: operation not permitted`). Series A started the container before any policy existed. After the revocation every
  file operation is refused whatever the default (`deny_override`), so the refusal criteria and the verdicts are unchanged; in B the only refusal of a read or a write is the revocation itself.
* Allowed: the client program `/rgr-client/xc` (programs); the pilot VM `10.44.1.30` on TCP 32201 (echo server) and 32207 (push server). File rules (present as rules, and the policy hash covers them): `/rgr/f/f01`, `/rgr/w/w01`, `/rgr/w/w02`, `/rgr/w/w03`, **`/state/started`** (the marker that the entry point writes: it now runs under the policy)
  and **`/dev/null`** (device paths are denied by default and the runtime reopens it; series S allows it for the same reason). The UDP port 32208 of the pilot and the IPv6 loopback port 32209 inside the Pod have no rule.
* The revocation is `kubectl patch aiplacementdecision … --subresource=status -p '{"status":{"decision":"revoked"}}'`; the request time is read on the pilot clock.
* 30 slots `XT-001..XT-030`, ten blocks of three Pods (one per case, in the seeded order of A). Three calibration slots `EP-01..EP-03` (one per case) come first and are never counted.
* Agent: one configuration, identical for every slot and to A: `--poll-interval=10000ms --evidence-interval=30s --watch-revocation=true --worker-trust-validation=true`, gate required.

## One slot

1. Fresh namespace and Pod, **created under the startup gate** (RuntimeClass `rgstartup`, container named `probe`: the gate wrapper only accepts the names `probe` and `launcher`). The container is the busybox image whose entry
   point is the static client `xc` (`restartPolicy: Always`). The pilot starts the three servers (TCP echo, TCP push, UDP receiver) and the evidence collectors.
2. **The pilot asks the orchestrator for a signed decision right after the Pod is created**, installs it and sets its status to allow. The container start is held by the gate until the policy is active; the pilot then waits for
   the Pod to be Ready (at most 90 s) and starts the helper process in the container, **under the policy** (A: before any policy). The orchestrator reads the kernel rule tables of the Pod's cgroups.
   The Pod opens what the case needs before the revocation (case 4: two read descriptors, two write descriptors, two TCP connections to the push server; case 5: the IPv6 listener inside the Pod).
3. Baseline, revocation, probes, operations after the revocation: as in A (read, write and connect baselines must succeed with their witness; the first refused new connection confirms the revocation, ten more
   probes are recorded; then the operations of the case). Case 3: the pilot sends SIGTERM to the process 1 of the container; the kubelet creates a new container in the same Pod. **The gate holds it**: the agent denies its
   new cgroup at once and does not release it because the Pod is revoked; the runtime hook fails after 45 s and the kubelet reports a start error. If the container nevertheless starts, the client probes every 20 ms as in A and
   the first refusals are judged as in A.
4. **In parallel with the operations**, a thread collects the first signed report of the agent that says `authorizationState: revoked` (the agent reports every 30 s; at most 75 s are allowed) and gives it to the
   external verifier on the pilot (unprivileged user), against the policy that was active and against the policy as the revocation left it. The report is a witness of the slot (below).
5. The orchestrator reads the kernel maps again, the files on the node, the receipts, the agent log, the wrapper log of the gate and the events; the slot is sealed.

## Verdicts and witnesses

The table of A applies unchanged (read, write, connect/send/UDP, receive, IPv6 connect: allowed or refused by return code and witness outside the call; any other combination is inconclusive).

Case 3 has three outcomes that are never merged:

| outcome | evidence required |
|---|---|
| `start_suspended` | the agent log shows a provisional denial for a **new cgroup of the Pod** and **no release** for it; the log of the container has no restart line (no process ran); the kubelet state is a start error. The wrapper line and the hook error of the event are recorded. |
| refused | the container started; every first access is refused (EPERM, no effect) |
| not refused | the container started and an access was allowed: a finding, never a reason to exclude a Pod |

A start counts as suspended only with both witnesses (the denial of the new cgroup, and the absence of a release); a missing start without them is `witness_missing`.

Every slot must also show that the container was **released by the gate** at its first start (a `startup reply` for its cgroup), and that a **signed report that says revoked** was collected. The report is accepted only if:
the signature, the algorithm, the monitor identity, the freshness checks (issue, expiry, age ≤ 45 s), the authorization state and the authorization currency (≤ 45 s) pass in the external verifier; the report carries the decision hash and the policy hash of the active policy; it is not reported as
authorized; and the only check that may fail is `policy-generation`, which must then equal the generation of the revoked policy (revocation advances the generation of the policy and empties its spec, so the verifier cannot
return `valid` for a revoked report; this is reported for every slot, not hidden). The thresholds are the ones used for the other series; none was changed.

## Classification

As in A, plus: a missing gate release, a missing or unacceptable revoked report, or an unproven suspension are `witness_missing` (`non_evaluable`, one retry with a new Pod, both tries kept and counted).
`start_suspended` stays evaluable. Operations that the kernel does not refuse are findings.

## Reading the results

Per case and operation: the number of Pods in which the operation was refused, not refused, or suspended, with the exact (Clopper–Pearson) 95 % interval of the proportion not refused (0 of 10 not refused is compatible with up to 31 %).
Case 3 reports how many restarts were suspended and, if any container started, the window and the successes before the first refusal. The delay from the request to the first refused new connection, the report
(delay after the request, verifier verdict, failed checks) and the gate (release of the first start, denial of new cgroups) are reported for the 30 Pods. **The results of A and B are shown side by side and never merged.** No hypothesis test is made. Nothing is
extrapolated to other builds or other agent settings.

## Segments, cost and publication

One reservation of 6 000 s and 3.00 USD covers the series (set-up, three calibration Pods, ten blocks, release); the series itself is allowed 4 800 s (the figures of Amendment 1 of A, unchanged). The development Pods lasted 52 to 87 s, so the 30 Pods take about
40 minutes. The series stops at the end of the last block that fits; a position that does not run is declared, not dropped. Results are published after every block. No archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.

## Limits written before the series

* IPv6: the VNet has no IPv6 path to the pilot VM, so the listener is inside the Pod (on `::1`); the receiver of that case is not independent of the Pod.
* A UDP datagram can be lost on the path; such a case is inconclusive and the slot is repeated once.
* Reads, writes, sends and receives on descriptors are performed by the same client process that opened them.
* The case 3 measurement of A (the window of the unprotected restart) cannot be repeated if the gate holds every restart; B then answers a different question (is the start suspended) and does not contradict A.
* The agent configuration is one; the gate wait depends on how the agent learns about a new cgroup (10 s poll here) and on the 45 s of the runtime hook.

## Development session

A development session ran on the same bench on 2026-12-17 (17:53–18:19 UTC, three machines, about 0.46 USD, outside the series' allowance) with the corrected build. Seven Pods were run, none counted or published as a result; they found
and fixed these defects of the tooling and of the policy before the freeze: the eBPF program names were longer than the 15 characters that the kernel keeps (the bench checks would have missed three hooks); a hook-set check
that required six programs also when the archived agent (three programs) was running; a default-deny file policy that the container runtime itself violates (above); `/dev/null` not allowed; a wait for the Pod that used a longer limit than the kubectl wrapper; a
verifier rule that no report of a revoked Pod could satisfy; and the report of case 3 collected after the restart wait, when its authorization currency had already expired. After the fixes one Pod of each case ran to the end and was audited: the descriptors, the UDP datagram and the IPv6 connection were refused, and the restarted container was held by the gate.
The development tree is not part of the repository.
