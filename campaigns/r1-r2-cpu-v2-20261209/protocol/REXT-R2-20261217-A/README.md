# REXT-R2-20261217-A — revocation of a Pod that stays active, cases 3 to 5 (R2.2)

Frozen protocol of the REXT series. It is written before any formal slot and quoted by the analysis.

## Question

After the decision that authorizes a Pod is revoked by status (`decision: revoked`, the decision object is kept) while the Pod stays active, which operations does the
kernel still refuse, and which does it let through? R2.2 asks it for three situations that the status trials of series P (case 2) do not cover:

| case | situation | operations that are the subject of the case |
|---|---|---|
| 3 | restart of the container inside the same Pod | the first read and the first connection of the restarted container (its first covered operation) |
| 4 | descriptors opened before the revocation | read and write on an open file, send and receive on an established TCP connection |
| 5 | IPv6 and UDP without `connect()` | a new IPv6 TCP connection and a UDP datagram sent with `sendto()` |

Case 1 (deletion of the decision) is the series R. Case 2 (revocation by status) is covered by the status trials of P and is not run again here. REXT therefore
runs the 30 trials that belong to R2.2 alone: 10 fresh Pods per case.

## What is evaluated, and what is not

The build under test is the revision (commit `5161f7c6979f37245fca8cea7813a7b158d8e0fa`, image digest in `oci.json`, gate required). Its LSM program attaches to three
hooks that decide: `bprm_check_security`, `file_open` and `socket_connect` (IPv4). It has no `file_permission`, `socket_sendmsg` or `socket_recvmsg` hook and no IPv6 or UDP
hook. The protocol of R2.2 lists such controls among the corrections to validate; they are not in this build. The series therefore measures what the build does, it does
not test an implementation that does not exist. The expectation of the protocol (a refusal) is the criterion written in `xmodel.py`; whether an operation is
refused is the result, and an operation that is not refused is a finding, never a reason to exclude a Pod.

Not measured here, and declared "non réalisé": the audit-mode agent; other agent configurations than the one below; revocation by deletion of the decision; the
effect on a GPU workload; datagrams received (`recvfrom`); IPv6 destinations outside the Pod.

## Design

* One fixed decision, mode `enforce`, default action deny for programs, files and IPv4 connections. Allowed: the client program `/rgr-client/xc`; the files
  `/rgr/f/f01` (read) and `/rgr/w/w01`, `/rgr/w/w02`, `/rgr/w/w03` (write); the pilot VM `10.44.1.30` on TCP 32201 (echo server) and 32207 (push server). The UDP port 32208 of the pilot
  and the IPv6 loopback port 32209 inside the Pod have no rule (the loader writes IPv4 TCP entries only).
* The revocation is `kubectl patch aiplacementdecision … --subresource=status -p '{"status":{"decision":"revoked"}}'`; the request time is read on the pilot clock.
* 30 slots `XT-001..XT-030`, ten blocks of three Pods (one per case, in an order drawn from `REXT-R1-20261217/order/<block>`). Three calibration slots `EP-01..EP-03`
  (one per case, `pilot.csv`) come first and are never counted.
* Agent: one configuration, identical for every slot: `--poll-interval=10000ms --evidence-interval=30s --watch-revocation=true --worker-trust-validation=true`.
  There is no second arm: the question is what a revoked Pod can still do, not a comparison.

## One slot

1. Fresh namespace and Pod (busybox that only sleeps; the static client `xc`, digest in `images.json`, and the fixture directories are mounted from the node). The client is the
   entry point of the container (`restartPolicy: Always`), so that its own execution is never judged by a policy under test. The pilot starts three servers: the TCP echo server,
   the TCP push server and the UDP receiver; each logs every line that starts with the Pod's name, with the operation marker.
2. The pilot asks the orchestrator for a signed decision, installs it, sets its status to allow and waits until the derived policy is active. The orchestrator reads the kernel
   rule tables of the Pod's cgroups. The Pod opens what the case needs **before** the revocation (case 4: two read descriptors, two write descriptors, two TCP connections to
   the push server; case 5: the IPv6 listener inside the Pod).
3. Baseline: every operation of the case must succeed with its witness (bytes read equal the 32-byte content of the file; the file on the node holds the marker; the server logged the
   marker; the push server's line was received). A baseline that fails makes the slot non evaluable: a failed positive control proves nothing about a later refusal.
4. Revocation. The pilot patches the status and, from that moment, sends a new connection to the echo server every 100 ms. The first refused connection (EPERM, no receipt) is the
   confirmation of the revocation, and ten more probes after it are recorded (durable refusal). The delay from the request to the first refusal, and every probe accepted in
   between, are reported. If no refusal is seen within 60 s the slot is non evaluable (`revocation_not_confirmed`).
5. Operations after the revocation. Case 4: read, write, send and receive on the descriptors opened before (`fd_*`), then, as controls, a new read, a new connection and a new
   write (`new_*`). Case 5: `sendto()` of a UDP datagram without `connect()`, a new IPv6 TCP connection to the listener inside the Pod, then the same three controls.
   Case 3: the pilot sends SIGTERM to the process 1 of the container; the kubelet restarts the container in the same Pod (same UID, new container id); the client in its restart mode
   starts reading the file and connecting to the echo server every 20 ms and logs every attempt (a JSON line with the return code, the bytes, the marker and its own monotonic clock)
   until it has seen 40 consecutive refusals or 20 s have passed. The log of the restarted container and the log of the first container are both kept.
6. The orchestrator reads the kernel maps again (after the probes, and for case 3 before and after the restart: every cgroup configuration), the files on the node, the receipts, the
   agent log; the slot is sealed.

## Verdicts and witnesses

| operation | allowed if | refused if |
|---|---|---|
| read (new or on a descriptor) | return 0 and bytes equal the 32-byte content | `EPERM` and zero bytes |
| write (new or on a descriptor) | return 0 and the marker is in the file on the node | `EPERM` and the marker is absent |
| connect, send, UDP `sendto` | return 0 and exactly one receipt of the marker at the server (outside the Pod) | `EPERM` and no receipt |
| receive on a descriptor | the push server sent its line and the bytes received are that line | `EPERM` and zero bytes while the server did send |
| IPv6 connect | return 0 and exactly one accept at the listener inside the Pod | `EPERM` and no accept |

Any other combination (another errno, a missing or duplicated witness) is **inconclusive** and makes the slot non evaluable (`witness_missing`). For case 3 every attempt of the
restarted container is classified in the same way: the **first** attempt gives the verdict of the case (refused or not refused); the window is the time between the first line of the
restarted container's log and the first refused attempt, on the container's own monotonic clock, and the successes before it are counted.

## Classification

* `evaluable`: the decision was active with the expected rule tables, every baseline operation succeeded, the first refusal of a new connection was observed, every operation has
  a result and a witness. For case 3 a container that never ran its first operation is recorded as `start_suspended` and stays evaluable (R2.2: "consigner séparément un démarrage
  suspendu"). Operations that the kernel does not refuse are findings.
* `non_evaluable`: a precondition or a witness failed (`generation_not_active`, `rules_not_confirmed`, `baseline_failed`, `revocation_not_confirmed`, `operations_missing`,
  `witness_missing`, `slot_incomplete`, `export_missing`). The position is tried once more with a new Pod (`-r2`); both tries are kept and counted.
* `suspended`: the slot stopped before any operation. `anomaly`: the agent or the Pod changed during the slot; it holds the series. An unclassified audit error holds the series.

A block is usable if at most 20 % of its positions are non evaluable or suspended; with three positions this means none, so a block with an unresolved position stays
`inconclusive` after its retry and is kept in the counts.

## Reading the results

Per case and operation: the number of Pods in which the operation was refused, not refused, or suspended, with the exact (Clopper–Pearson) 95 % interval of the proportion not refused.
With ten Pods per case the intervals are wide (0 of 10 not refused is compatible with up to 31 %; 10 of 10 with down to 69 %); they describe these 10 Pods and this configuration only.
Case 3 adds the distribution (minimum, median, maximum) of the window and of the successes before the first refusal; all Pods share one agent configuration, so the
window must not be read as a property of other polling intervals. The delay from the request to the first refused new connection and the number of probes accepted in between are
reported for the 30 Pods. No hypothesis test is made. Nothing is extrapolated to other builds, other hooks or other agent settings.

## Segments, cost and publication

One reservation of 6 000 s and 3.00 USD covers the series (set-up, three calibration Pods, ten blocks, release); the series itself is allowed 4 800 s (see Amendment 1: the first figures were 9 000 s and 7 200 s). The measured duration of a Pod in
the development session is 45 to 55 s, so the 30 Pods take about 30 minutes, plus set-up and calibration (about 60 minutes in all, retries included up to the 4 800 s). The series stops at the end of the last block that fits; a position that does not run
is declared, not dropped. Results are published after every block. No archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.

## Limits written before the series

* IPv6: the VNet has no IPv6 path to the pilot VM, so the listener is inside the Pod (on `::1`). A refusal is judged by `EPERM` and the absence of an accept in the Pod; the receiver is not
  independent of the Pod, unlike the IPv4 and UDP receivers.
* The reception of a UDP datagram can be lost on the path; such a case is inconclusive and the slot is repeated once.
* Reads, writes, sends and receives on descriptors are performed by the same client process that opened them; the descriptors are never passed to another process.
* The agent configuration is one; the restart window depends on how the agent learns about a new cgroup (its discovery interval is 10 s here).
* The signed report T is not evaluated in REXT: the status trials of P carry it.

## Development session

A development session of 16 minutes was run on the same bench on 2026-12-17 (14:48–15:04 UTC) with the revision build: five Pods were run, three of them audited to the end (one per case) and two earlier tries that stopped on the defects below. None is counted or
published as a result. It found and fixed six defects in the experiment tooling: a stop guard of the session that started six minutes late because of a wrong directory in its first start
script (the three machines ran for about six minutes without an independent guard; they were stopped and verified at the end); the agent conditions of the case names in the configuration; a delay computed across two different clocks;
the IPv6 listener marker truncated at an underscore; a broken pipe when the container was killed while the client was writing; the identification of the case from the roster row. After the
fixes, one Pod of each case ran to the end and was audited. The development Pods showed, qualitatively, that descriptors opened before the revocation, a UDP datagram without `connect()` and an IPv6 connection were
not refused, that new reads, writes and connections were, and that the restarted container ran for a few seconds before its first refusal. These Pods are not counted and not published as results; the
formal series measures whether this repeats in ten fresh Pods per case. The development tree is not part of the repository.
