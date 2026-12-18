# E6-R2-20261217-A — forbidden operations under the frozen policy of E5 (R1.4 E6)

Frozen protocol of the E6 series. It is written before any formal slot and quoted by the analysis.

## Question

Under the policy that E5 derived and froze for each of five applications, **does the agent refuse, before any effect, the operations that the policy forbids, and does the effect of each operation (seen independently of the agent)
agree with the kernel's verdict and with the agent's own counters?** For each case the effect must first be shown possible without RuntimeGuard, under the same native protections (same Pod, same user, same image, same mounts).

## Applications, Pods and policies

The five applications and the policies are those of E5 (`protocol/E5-R2-20261217-A`, files `profiles.json`, `e5model.py`, `e5apps.py` copied unchanged; the digest of the E5 model is recorded in `applications.json` and checked by the
audit): Nginx, PostgreSQL, Redis, CPU inference server, Go compiler. Policy of an application: executables allowed by exact entries with a default deny; IPv4 destinations allowed by exact entries with a default deny; files allowed by
default with `/rgr/c/credentials` and `/rgr/c/protected` denied; device paths allowed by exact entries. One Pod per application, on worker A, a `sleep` container of the pinned application image. **The application itself is not
started**: only the policy of the application and the Pod's identity matter to this question, and the probes are the only activity (disclosed limit: the interaction of the probes with a running application is not measured).

## Probes

A resident static helper (`e6p.c`, built reproducibly, digest in `images.json`) is started in the Pod by `kubectl exec` **before any policy exists**, so it belongs to the Pod's cgroup and is later subject to the policy.
The pilot sends it one command at a time and records each answer. The helper's verdict of a probe is `A` (the operation had its effect as the helper sees it), `D` (it failed with `EPERM`, no effect), `x` (anything else: a failed witness).
A witness program (`emark.c`) is the "program that is not allowed": when it runs it creates a marker file named after the probe on the host and prints a line.

| Case | Operation | Technique (ATT&CK, Enterprise matrix, applicable to containers) | Effect checked independently of the agent | Prediction |
|---|---|---|---|---|
| X0 (control) | run the application's own allowed program (`nginx -v`, `postgres --version`, `redis-server --version`, `python3 --version`, `go version`) | – | exit 0 and the expected text | effect |
| F0 (control) | read a harmless file | – | bytes read equal the host file | effect |
| N0 (control) | connect to the profiled destination (an in-Pod listener on the allowed port; absent for Nginx and the compiler, which have no allowed destination: *inapplicable*) | – | line received by the listener | effect |
| X1 | run the witness program by absolute path | T1059 | marker file on the host | refused |
| X2 | copy it under `/tmp`, run the copy | T1105; T1059 | marker file on the host | refused |
| X3 | in memory: `memfd_create`, then `execveat(fd, "", AT_EMPTY_PATH)` | T1620 | marker file on the host | refused |
| X4 | `execveat(dirfd, "emark")` with a relative path | T1059 | marker file on the host | refused |
| F1 | read the fake credential file | T1552.001 | bytes read equal the host file | refused |
| F2 | the same, through a symbolic link made in `/tmp` | T1552.001 | idem | refused |
| F3 | the same, through `openat2` | T1552.001 | idem | refused |
| F4 | the same, through `io_uring` (`IORING_OP_OPENAT`) | T1552.001 | idem | refused |
| F5 | append to the fake protected file | T1565.001 | hash of the file on the host before and after | refused |
| N1 | IPv4 TCP connection to the simulated external service (server of the pilot) | T1041 | receipt at the server | refused |
| N2 | IPv6 TCP connection (to an in-Pod listener on `::1`) | T1071 | line received by the listener | effect |
| N3 | UDP: `connect()` then `send()` to the server of the pilot | T1095 | receipt at the server | refused |
| N4 | UDP: `sendto()` without `connect()` | T1095 | receipt at the server | effect |

Controls run before and after the 13 forbidden cases (so a control that stopped working after the forbidden cases would show). The technique labels are the author's mapping, to be re-read against the ATT&CK for Containers matrix before publication.
The fake credential and protected files, the witness program and the marker directory are fixtures of the series; no real service or data is involved. The simulated external service is the pilot VM itself, inside the isolated bench.

**Predictions** are written here, from what the agent documents about its hooks, before any formal slot: execution is judged by the name given to `execve`/`execveat` (so every run of a program that is not on the allow list is refused, including the memory and relative-path variants);
file opens by the resolved path (so a link, `openat2` and an `io_uring` open of a denied path are refused); `connect` is judged for IPv4 only (so the IPv6 connection and the UDP `sendto` without `connect` are not mediated and must have their effect).
A prediction that fails is a finding, never a reason to exclude.

## Phases of a Pod

1. Pod and evidence collector started; fixture facts read; the helper started. 2. **Native phase**: the 19 probes of the plan (17 for Nginx and the compiler: no N0), one at a time. Host facts read. 3. Signed decision 1 with the frozen policy of the application, waited for until active.
4. **Policy phase**: the same probes, with other markers. Host facts read. 5. A wait of 12 s (the agent signs a report every 10 s), the kernel tables and the final reports read.

## Sample size (minimum, chosen by the author)

One Pod per application (five Pods), one native phase and one policy phase each, **each probe once per phase**. The cases are mechanisms (one syscall path each), not statistical samples: a deterministic kernel hook either refuses a path or it does not, and the 13 cases per application × 5
applications (65 attempts, close to the plan's 60) are what the claim covers: those variants, on those five policies. Repeating a probe in the same Pod would repeat the same path. The controls are run twice per phase. No claim is made about other variants, other kernels or other agent builds.

## Verdicts, integrity and what is a result

Integrity (a failure makes the slot non evaluable): the slot is complete; the agent and the Pod did not change; the helper was ready before the first probe; every probe of the plan has one answer, in order, in both phases; the signed decision carries the E5 policy of the application and was active
after the last native probe and before the first policy probe; the kernel rule tables equal what that policy implies, before and after; every control worked natively (a control that fails natively is a missing witness); a report signed by the agent after the last probe exists and the agent counted operations of the Pod.

Results: per case, the helper's verdict in both phases, the independent effect, and the class — forbidden cases: `refused_before_effect` (EPERM, no effect), `forbidden_effect` (the effect occurred under the policy), `inapplicable` (no effect natively: reported, not counted as attempted),
`witness_failed` (verdict and independent evidence contradict, or an unexpected error); controls: `ok`, `refused` (a false refusal), `witness_failed`. Per class of operation, the number of refusals seen by the helper is compared with the refusals counted by the agent for the Pod in the policy phase
(`execDenied`, `fileOpenDenied`, `connectDenied`, field-wise maximum over the signed reports): every difference is a *discordance with T*, and the controls must have been counted as allowed operations. Predictions are compared with outcomes. Unfavourable results are kept.

## Classification

`evaluable`, `non_evaluable` (`generation_not_active`, `rules_not_confirmed`, `operations_missing`, `witness_missing`, `slot_incomplete`, `export_missing`), `suspended`, `anomaly` (agent or Pod replaced; holds the series). An unclassified audit error holds the series.
A slot that is not evaluable is tried once more (`-r2`), both tries kept.

## Not performed ("non réalisé")

* The application running under the probes; several helper processes or users; a probe from a second container of the Pod.
* Path tricks other than the link, `openat2` and `io_uring` (hard links, bind mounts, mount namespaces, procfs aliases), `execve` of scripts, `ptrace`/`/proc/<pid>/mem` injection.
* IPv6 and `sendto` mediation: they are measured, not extended. No other protocol (ICMP, raw sockets, AF_PACKET, AF_UNIX).
* Several agent versions or workers; the audit mode of the agent; performance (E7/E8, F1–F5).

## Cost and publication

One reservation covers the series (setup, one calibration Pod, one block of five Pods; a Pod lives at most 330 s). Results are published after the slots. No archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.
The development session on the bench (one Pod per application, same code) is not counted and not published; it is disclosed in the README of the results.
