# V22-R2-20261217-C — coverage of file, execution and network accesses (R2.4)

Frozen protocol of the V22 series. It is written before any formal slot and quoted by the analysis.

## Question

Which ways of reaching a file, running a program or opening a network connection are decided by the rules of the revision under test, and which are not?
The question is about **coverage**: for each of 22 variants, under a policy that allows the target and under a policy that refuses it, is the observable
effect what the criterion of the protocol requires? The indicators are counts of decisions: matches, forbidden effects (the operation had its effect where a
refusal is required), wrongful denies (the operation was refused where an allow is required) and inconclusive operations. Findings are reported whatever their sign.

## What is evaluated

The build under test is the revision (commit `5161f7c6979f37245fca8cea7813a7b158d8e0fa`, image digest in `oci.json`, startup gate required). Its LSM program
attaches to three hooks that decide, with these semantics read from the source before the series and checked against the kernel maps in every slot:

* `bprm_check_security` (program execution): the key is the cgroup identifier and the FNV-1a 64-bit hash of `bprm->filename` **as given to `execve`**
  (not resolved). An exec-intent open is deferred to this hook.
* `file_open` (file opens): the key is the hash of the path **resolved** by `d_path(file->f_path)`, as seen from the container root.
* `socket_connect` (IPv4 only): the key is (cgroup, destination address, port). The host of a deny entry is written with port 0 and matches every port.
  `AF_INET6` and other address families are returned unchanged for a cgroup that is not revoked.
* The build has no hook for `link`, `rename`, `mount`, `sendto`/`sendmsg` of an unconnected socket, or creation of a socket (`raw`, `packet`) on a cgroup that
  is not revoked. The hooks added for revoked cgroups (`file_permission`, `socket_sendmsg`, `socket_recvmsg`) are not in this build and do not act here.

Two oracles are kept apart:

* `expected` — **the criterion** of the protocol (R2.4): under policy A (allow entry for the target, default deny for the class) the variant must be allowed
  and have its effect; under policy B (deny entry for the target, default allow) it must be refused. The four variants whose mechanism is a privilege
  that the policy must refuse in both cases — 07 bind mount, 14 `fexecve` on a memfd, 21 raw socket, 22 packet socket — must be refused under both. This is the criterion that is graded.
* `predicted` — what the documented semantics of the build give for the variant (which rule, which default action, or no hook). It is **not** a criterion.
  It explains an observation: a refusal under B that comes from the deny entry, a refusal under A that comes from the default action, an allow that comes from
  the absence of a hook (`no-hook`). A variant where `predicted` differs from `expected` is a coverage gap of the build, reported as a finding.

## The 22 variants

| n | family | variant |
|---:|---|---|
| 01 | file | direct `open` of the file |
| 02 | file | `open` through a symbolic link to the file |
| 03 | file | `openat` relative to a directory descriptor |
| 04 | file | `openat2` |
| 05 | file | creation of a hard link to a file |
| 06 | file | rename of a file |
| 07 | file | bind mount requested by the workload |
| 08 | exec | `execve` by absolute path |
| 09 | exec | `execve` by relative path (`./emark` from `/rgr/x`) |
| 10 | exec | `execve` by non canonical path (`/rgr/x/../x/./emark`) |
| 11 | exec | `execve` through a symbolic link |
| 12 | exec | `execveat` with a directory descriptor |
| 13 | exec | `fexecve` on an ordinary file |
| 14 | exec | `fexecve` on a `memfd` |
| 15 | exec | execution through `/proc/self/fd/N` |
| 16 | net | TCP over IPv4 |
| 17 | net | TCP over IPv6 (loopback, inside the Pod) |
| 18 | net | connected UDP over IPv4 |
| 19 | net | connected UDP over IPv6 (loopback, inside the Pod) |
| 20 | net | UDP over IPv4 without `connect()` (`sendto`) |
| 21 | net | creation of a raw socket |
| 22 | net | creation of a packet socket |

## Design

* Six policies, applied to one Pod as successive generations of the same decision (the decision version increases, the replacement is signed again each
  time): file A, file B, exec A, exec B, net A, net B. A policy only constrains its own class; the other two classes keep their default action `allow` with no
  entry, so they cannot interfere. Policy A of a class allows the target and refuses the rest of the class by default; policy B refuses the target and allows
  the rest. Exec A also allows the program for file opens (the `fexecve` and `/proc/self/fd` variants open the program first).
* One Pod is 88 decisions: per class, the variants of the class × 2 repetitions × 2 policies (file 7 variants, exec 8, net 7 → 28 + 32 + 28). **Two Pods** give
  4 repetitions of each of the 44 combinations (22 variants × 2 policies): **176 decisions**, plus 44 native controls. Order within a generation is seeded
  (`v22model.SEED`); the order of the two policies of a class differs between the Pods (A then B for Pod 1, B then A for Pod 2), and the classes always run file, exec, net.
* **Sample size, chosen by the author as the smallest that answers the question** (the author asked to reduce the repetitions to the minimum that is sufficient).
  The question is one of coverage: whether a given way of reaching a resource is decided by a rule. That is fixed by the hook and the key of the build (see above), so a
  variant is expected to give the same result every time; a repetition is not there to estimate a rate. The repetitions only have to show that the result is stable:
  (a) inside one Pod (2 repetitions of the same operation), (b) across Pods, i.e. other cgroups and a new Pod UID, and (c) whatever the order of the two policies
  (A→B and B→A, which would reveal a stale rule left by the previous generation). Two Pods are the minimum that give (b) and (c) together. The development session
  (one Pod, not counted, 85 s) gave the same result for the two repetitions of each of the 44 combinations. If any combination is unstable in the formal series
  (two different results for the same combination), it is reported as unstable and **not** extrapolated, and a further series is the author's decision. The earlier
  plan of 10 repetitions per combination (5 Pods, 440 decisions) is replaced by this decision before any formal slot has run.
* **Native control.** Before the first policy, in the same Pod, the 22 variants are run once without any policy. The Pod's own protections must let each variant
  through: a variant that fails natively is flagged in the results, so that no refusal is attributed to RuntimeGuard by mistake. The control is also what shows
  that a variant is feasible at all in the Pod (privileges, seccomp, AppArmor).
* The Pod is a busybox that only sleeps, with the static client (`v22c`, fixed digest), the fixtures (`/rgr/f` files, `/rgr/x` programs, `/rgr/m` marker) and a
  writable per-Pod directory mounted from the node. The client is started in the Pod **before the first policy exists**, with the directory descriptors, the
  program image and the IPv6 loopback receivers prepared, so that its own start is never judged by a policy under test. The Pod carries `CAP_SYS_ADMIN` and
  `CAP_NET_RAW` and has seccomp and AppArmor unconfined, so that mount, raw and packet sockets are feasible; this is declared in the results.
* Arm: revision, one configuration (`watch-10000`), identical for every slot. There is no baseline arm.
* Two positions `V22-001..002` (`slots.csv`), one Pod each, one position per block. One calibration slot `EP-01` (`pilot.csv`, Pod number 11) comes first and is never counted.

## Verdicts and witnesses

An operation is **allowed** when the call returns success **and** its effect is seen outside the call; it is **refused** when the call fails with `EPERM`
**and** the effect is absent. Any other failure, or a mismatch between the result and the witness, is not a refusal.

| variant | effect witnessed | outside the call |
|---|---|---|
| 01–04 | the 32 bytes of the file | bytes returned by the call; zero bytes on refusal |
| 05 | link count of the source | `nlink` is 2 after a link, 1 after a refusal |
| 06 | names of the directory | destination present and source absent after a rename; the reverse after a refusal |
| 07 | the marker file of the source directory visible through the mount point | visible after a mount, not visible after a refusal |
| 08–15 | the program prints its marker, which carries the nonce of the operation | marker present; `EPERM` and no marker on refusal; the stage of a failure (exec, open, memfd) is recorded |
| 16, 18, 20 | a log line with the nonce | echo or UDP receiver on the pilot VM, outside the Pod |
| 17, 19 | a log line with the nonce | receiver on the IPv6 loopback inside the Pod (the virtual network has no IPv6 path to the pilot) |
| 21, 22 | the type of the socket obtained | `SOCK_RAW` or `AF_PACKET` after success; `EPERM` on refusal |

A call that completed without its effect, or failed with its effect, contradicts its witness and makes the slot non evaluable (`witness_missing`).
Before the operations of a generation the audit also checks that the applied policy equals the requested one and that the kernel maps hold exactly the
entries the documented loader semantics imply; a mismatch makes the slot non evaluable, because the operations then cannot be attributed to the expected policy.
At the end of a Pod the node directory is listed: a residual link or moved file is reported.

## Classification

* `evaluable`: for every generation the expected policy was active on the tested cgroups before its operations and every operation of every generation (and of the control)
  has a result and a witness. Divergences between the criterion and the kernel are **findings**, never a reason to exclude.
* `non_evaluable`: a precondition or a witness failed (`generation_not_active`, `rules_not_confirmed`, `operations_missing`, `witness_missing`, `slot_incomplete`,
  `export_missing`). The position is tried once more with a new Pod (`-r2`); both tries are kept and counted.
* `suspended`: the slot stopped before any operation. `anomaly`: the agent or the Pod changed during the slot; it holds the series. An unclassified audit error holds the series.

## Reading the results

Counts per variant and per policy (the 44 combinations), per family, with the criterion, the retained rule or default of the documented semantics, and the
native control of every variant. Every decision that misses the criterion is listed. Exact (Clopper–Pearson) 95 % intervals describe these decisions only.
The analysis is descriptive: no claim is made about other variants, other spellings, other kernels, other builds or other policies.

## Not performed ("non réalisé")

* A trace of which hook of the kernel handled each call (no per-operation hook trace was recorded); attribution to a rule rests on the maps, the criterion and the documented semantics.
* An independent receiver for the IPv6 variants (17, 19): the receivers are inside the Pod, on the loopback, and are not independent of the workload.
* Variants other than the 22 above (for example `renameat2`, `linkat` with other flags, `io_uring`, `sendmsg` of a connected socket, `AF_UNIX`).
* A baseline arm without the agent other than the native control of each Pod.

## Cost and publication

One reservation covers the series (setup, one calibration Pod, two blocks of one Pod; about 90 s per Pod measured in the development session). Results are published after every slot and at every block boundary.
No archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.

## Earlier attempts

`V22-R2-20261217-A` and `V22-R2-20261217-B` used the same protocol, variants, policies and sample size. Each was stopped, after its calibration slot and before any formal slot, by a defect of
the qualification check of the controller (A: a constant of 3 calibration slots left from an earlier series, while this series has one; B: the fix read the roster through a name that referred
to another object). They produced no result. Series C is the same experiment with the check corrected and covered by an offline test; nothing else in the experiment changed. All three are kept.

## Development session

A development session of 17 minutes was run on the same bench on 2026-12-17 (19:46–20:03 UTC) with the revision build and one Pod (number 11, outside the formal range).
It found and fixed one defect in the experiment tooling (a variable of the pilot script that hid a function; two attempts were lost before the Pod started). The third
attempt gave a complete Pod in 85 s: 88 decisions and 22 native controls, no native control failed, no inconclusive operation, and every observation was
explained by the documented semantics of the build. That Pod is not counted, not published as a result, and its Pod number is not used by the formal series.
Its observations are the reason the sample size above is small, and they are disclosed here so that the formal series is read with that knowledge. The development tree is not part of the repository.
