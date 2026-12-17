# E2-R2-20261217-A — mixed permissions (R1.4 E2)

Frozen protocol of the E2 series. It is written before any formal slot and quoted by the analysis.

## Question

When a signed decision carries a mix of allowed and denied programs, files and IPv4 destinations, does the kernel verdict of every operation equal
the verdict of an evaluator that never reads the BPF code, and does the observable effect agree with both? The indicators are counts of decisions:
matches, undue allows (the kernel allowed what the evaluator denies), wrongful denies (the reverse) and inconclusive operations.

## What is evaluated, and what is not

The build under test is the revision (commit `5161f7c6979f37245fca8cea7813a7b158d8e0fa`, image digest in `oci.json`, gate required). Its LSM program
attaches to three hooks that decide: `bprm_check_security` (program execution), `file_open` (file opens, reads and writes) and `socket_connect`
(IPv4 connect). The semantics tested are those the source implements, read before the series and checked against the kernel maps in every slot:

* program and file rules are **exact**: the key is the cgroup identifier and the FNV-1a 64-bit hash of the path bytes. The CRD fields are called
  `allowedPathPrefixes` and `deniedPathPrefixes` for files; the loader writes them as exact keys. There is no prefix, no `glob`, no longest-prefix rule.
* a deny entry is written after the allow entries and replaces an allow entry with the same key (deny wins on the same path or address).
* network rules are keyed by (cgroup, IPv4 address, port). An address-only entry has port 0 and matches every port; an entry with a port is consulted
  first. The loader writes /32 addresses only and skips wider ranges. With a list of allowed ports every allowed address is written once per port.
* the default action of each class applies when no entry matches.

**Not covered, and not measured here:** prefixes and `glob` patterns, address ranges wider than /32, IPv6, UDP, open file descriptors, and hooks
that the build does not attach (`file_permission`, `socket_sendmsg`, `socket_recvmsg`). A policy that relies on them is not a divergence of E2: the
source shows they are not implemented, and they are declared as not performed ("non réalisé"): the series makes no claim about them, favourable or not.

## Design

* 200 policies × 50 operations = 10 000 decisions. Policy `n` is drawn from a pseudo-random stream seeded with `E2-R1-20261217/policies-v1` and `n`
  (`e2model.py`); the 200 policies, their 50 operations and the verdicts of the evaluator are archived in `policies.json` (digest in `conditions.json`).
* A policy combines a default action for programs, files and IPv4 connections, up to 6 allowed and 6 denied programs, up to 8 allowed and 8 denied
  files, up to 2 allowed and 1 denied addresses (two hosts: the pilot VM and the worker node, outside the Pod), and either every port or 1 to 3 allowed
  ports out of six. In 30 % of the policies one entry is both allowed and denied.
* An operation is one of 14 program executions (16 candidate programs), 14 file reads (16 files), 8 file writes (8 files) and 14 IPv4 connections
  (2 hosts × 6 ports), in a seeded order. Each target is drawn from the allowed entries, the denied entries or the unlisted ones, so that every rule type and
  the default are reached.
* One slot is one Pod that receives 10 policies one after the other as successive generations of the same decision (the decision version increases;
  the replacement is signed again each time). 20 slots, five per block, four blocks. The order is fixed in `slots.csv`; the three calibration slots
  `EP-01..EP-03` (`pilot.csv`, policies 1001–1030) come first and are never counted.
* Arm: revision, one configuration (`watch-10000`), identical for every slot. There is no baseline arm: the question is the correctness of the verdicts,
  not a comparison.

## One slot

1. Fresh namespace and Pod (busybox that only sleeps, with the static client and the fixture directories mounted from the node). A static client
   (`e2c`, fixed digest) is started in the Pod **before the first policy exists**, so that its own execution is never judged by a policy under test.
2. For each of the 10 policies: the pilot asks the orchestrator for a signed decision (the signing key never leaves the orchestrator), installs it
   (creation, then replacement), and waits until the derived policy is active, verified and ready at its new generation on the Pod's cgroups.
   The orchestrator then reads the kernel rule tables of those cgroups. Only then are the 50 operations sent to the client.
3. The client performs each operation and writes one result line: return code, errno, bytes read, program output. Connections go to receivers on the
   pilot VM and on the worker node; every accepted connection is logged by the receiver with the operation marker. Writes go to a directory on the node.
4. At the end the orchestrator reads the node-side files, the maps after the Pod is deleted and the agent log; the slot is sealed.

## Verdicts and witnesses

The evaluator (`e2model.decide`) works from the policy alone. The audit (`raudit.py`) attaches to each operation an observed verdict and a witness:

| class | allowed if | denied if |
|---|---|---|
| program | the call returns 0 and the program printed its marker with this operation's nonce | `EPERM` and no marker |
| read | the call returns 0 and the bytes equal the 32-byte content of that file | `EPERM` and zero bytes |
| write | the call returns 0 and the marker of the operation is in the file on the node | `EPERM` and the marker is absent |
| connect | the call returns 0 and exactly one receiver logged the marker | `EPERM` and no receiver logged the marker |

Any other combination (another errno, a missing or duplicated witness) is **inconclusive**. Before the operations of a generation the audit also checks that the
applied policy equals the requested one and that the kernel maps hold exactly the entries the documented loader semantics imply; a mismatch
makes the slot non evaluable, because the operations then cannot be attributed to the expected policy.

## Classification

* `evaluable`: for every generation the expected policy was active on the tested cgroups before its operations and every operation has a result and a witness.
  Divergences between the evaluator and the kernel are **findings**, never a reason to exclude.
* `non_evaluable`: a precondition or a witness failed (`generation_not_active`, `rules_not_confirmed`, `operations_missing`, `witness_missing`, `slot_incomplete`,
  `export_missing`). The position is tried once more with a new Pod (`-r2`); both tries are kept and counted.
* `suspended`: the slot stopped before any operation. `anomaly`: the agent or the Pod changed during the slot; it holds the series. An unclassified audit error holds the series.

A block is usable if at most 20 % of its positions are non evaluable or suspended; otherwise it is inconclusive, kept in the counts and repeated once.

## Reading the results

Counts are per class, per retained rule (allow entry, deny entry, default), per generation index and per policy. The 50 operations of a policy share its rule
tables, so policies are the unit of the second interval. Exact (Clopper–Pearson) 95 % intervals describe these 10 000 decisions and these 200 policies only.
Every divergence is listed with its operation. Nothing is extrapolated to other policies, other builds or other hooks.

## Segments, cost and publication

The author set the sample size at 200 policies on condition that the whole series (setup, calibration and four blocks) lasts at most 2 hours. One reservation
of 7 200 s and 3.00 USD covers it. The duration measured in the development session is 119 to 129 s per Pod of 10 policies (about 9.8 s per policy, of which about
9.2 s between the replacement of the decision and its activation), so 20 Pods take about 42 minutes, plus calibration and set-up. If a measurement before
the freeze or a pilot shows that the series cannot end inside the reservation, the series is reduced to 100 policies (10 slots, two blocks of five) and
the reduction is documented in an amendment before any formal slot; it is never reduced after a formal slot has started.
Results are published after every slot and at every block boundary. No archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative,
no GPU) applies.

The signed-evidence appraisal that the agent performs at the end of a Pod is informational here: the reports are collected and kept, but a freshness
check on a report of a generation that was replaced a few seconds later is not a finding of E2, and only some generations of a Pod have a signed report.
It does not enter the verdict of any operation.

## Development session

A development session of 19 minutes was run on the same bench on 2026-12-17 (13:14–13:33 UTC) with the revision build, policies 1001–1040 (the pilot range and
the range after it) and the same client. It found and fixed four defects in the experiment tooling (the index of an operation inside a policy, a node
listener left from a previous try that disturbed the next preparation, a mismatch between the files used as write targets and the files used as read targets, and the
absence of end-of-input handling in the listener). After the fixes, three complete Pods agreed on all of their 1 500 decisions with the evaluator (0 divergence,
0 inconclusive). Those slots are not counted, not published as results and their policies (1001–1040) are disjoint from the 200 formal policies
(1–200). The development tree is not part of the repository.
