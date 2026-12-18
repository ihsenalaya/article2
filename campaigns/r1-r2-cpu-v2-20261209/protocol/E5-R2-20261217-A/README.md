# E5-R2-20261217-A — legitimate workloads under a frozen policy (R1.4 E5)

Frozen protocol of the E5 series. It is written before any formal slot and quoted by the analysis.

## Question

When a policy is derived from the observed behaviour of an application and then frozen, **does the application still do its job under enforcement, with other seeds and other
mixes of requests than the ones that were profiled, and does the agent refuse any operation that the application legitimately performs?** (false refusals).

## Applications and workloads

Five applications, one Pod and one slot each, on worker A. Every command line is absolute (the hook hashes the filename given to `execve`) and is described once, in `e5apps.py`, which drives both
the profiling run and the runs on the bench.

| Application | Load | Task judged |
|---|---|---|
| Nginx (static files of 1, 16 and 128 KiB) | `wrk`, 2 threads, 16 connections, 30 s, from a second Pod without policy | no socket error, no non-2xx response, status and length of every body checked by a script |
| PostgreSQL 17 | `pgbench`, 8 clients, 30 s, from the same container | zero failed transactions, more than 100 transactions processed |
| Redis | `redis-benchmark`, 30 clients, 150 000 requests, three command groups | every group completes, no error reply |
| CPU inference (logistic model served over HTTP) | a Python client, 3 000 requests | every answer equals the local evaluation of the same model |
| Compilation (Go toolchain building `cmd/gofmt`, `cmd/pack` or `cmd/addr2line`, open source) | `go build`, then `go version -m` on the product | build exits with 0 and the product is a Go binary of the expected package |

The images are pinned by digest and imported into containerd on the worker. The Pod runs a `sleep` container of the application image: nothing of the application runs before the policy.

## Profile, frozen policy, validation

* **Profile.** One run per application with seed and mix 0, taken **locally with `strace` on the pinned images** (all calls to `execve`, `openat` of `/dev/...` and `connect` of every process, with the same users, ports and
  files as the Pod). **Deviation from the plan, disclosed:** the plan asks for the profile in the agent's audit mode; the agent exports counters per decision class, not paths, so no path-level profile can be read from it.
  Only executables that the kernel hook can see are kept: the filename exactly as given to `execve` (successful calls, plus calls that `strace` prints as unfinished in multi-threaded programs: a superset, never a subset),
  the IPv4 destinations, and the device paths opened. The profile is `profiles.json`.
* **Frozen policy of an application** (`e5model.policy`): executables allowed by exact entries with a default deny; IPv4 destinations of the profile allowed with a default deny; **files allowed by default**, with the exact
  paths of the fake credential files denied (`/rgr/c/credentials`, `/rgr/c/protected`: used by E6, absent from the Pods of E5); the device paths of the profile allowed by exact entries. The reason for the file rule is
  a property of the agent, not a choice: the hook compares exact resolved paths (there are no prefix rules), so a profile of every file opened by a database or a compiler (names generated at run time) cannot be an allow
  list. The device paths are a second property found during the development session: a path under `/dev/` is judged by the **device** default action, which the operator derives as deny and which the signed decision cannot
  change; the device paths opened by the application (`/dev/null` for the compiler, `/dev/urandom` for Redis) are therefore allowed explicitly. Executable and destination counters, not the file and device allow lists,
  are what a profile can establish here.
* **Validation (formal slots).** Each application is run once under its frozen policy with seed and mix 1 (other request mix, other seed, other package or command group than the profile). The policy is applied **before**
  the application starts: the application and every tool are started afterwards by `kubectl exec`, so every `execve` is judged by the policy. The only step before the policy is the native preparation of the data directory of
  PostgreSQL (`initdb`).
* **Native diagnostic.** A run without policy (same Pod, same load) exists only to explain a failed validation of the same application. It is not in the plan of the series; if one is needed it is a separate, declared series.
* The development session ran each application once on the bench with short loads (not counted, not published, disclosed in the README of the results).

## Sample size (minimum, chosen by the author)

One validation per application (five Pods). The claim is about **false refusals of legitimate operations**, and each run performs thousands to millions of them (Nginx and Redis each open files and connections at the pace of the
load; PostgreSQL executes four programs and about 2 000 file opens, connects eleven times; the compiler executes five programs): a run in which the agent refuses nothing bounds the rate of false refusals of that application's
profiled operations, a run with a refusal is a counter-example kept. Several seeds of the same mix would add operations of the same kind. The author asked for no repetition beyond what proves the point; the claim is not extended to
other applications, other mixes outside the three used, other agent builds or other kernels. Calibration: one slot `EP-01` (Nginx, 15 s load, never counted). A slot that is not evaluable is tried once more (`-r2`), both tries kept.

## Verdicts, integrity and what is a result

Integrity (a failure makes the slot non evaluable): the slot is complete; the agent and the Pods did not change; the signed decision 1 carries the frozen policy of the application, it was active before the first command that is not
the native preparation, and the kernel rule tables equal what that policy implies before and after the load; the judgement of the load is derived again from its recorded output and agrees with the pilot; the server (if any) did not stop during the load;
at least one report signed by the agent after the end of the load exists, and the agent counted executed programs of the Pod (the policy was mediating).

Results (never a reason to exclude): whether the task succeeded; the counters of the agent for the Pod (executions, file opens, device opens, connections; allowed and refused). The counters are cumulative; the report that the agent signs when the Pod
disappears can be empty, so the figure is the field-wise maximum over the signed reports of the Pod (one every 10 s); the pilot waits 12 s after the load so that a report follows it. A refused operation (`...Denied` > 0) is a false refusal
and is reported as such; a failed task is reported as such. Unfavourable results are kept.

## Classification

`evaluable`, `non_evaluable` (`generation_not_active`, `rules_not_confirmed`, `operations_missing`, `witness_missing`, `slot_incomplete`, `export_missing`), `suspended`, `anomaly` (agent or Pod replaced; holds the series). An unclassified
audit error holds the series.

## Not performed ("non réalisé")

* A profile taken in the audit mode of the agent (it exports counters, not paths).
* A file allow list from the profile (exact-path matching only), prefix rules, hard links and mount tricks (E6 deals with path variants).
* Several seeds per application, several agent versions, several workers, the native control of every application.
* Performance and overhead (E7/E8, F1–F5).

## Cost and publication

One reservation covers the series (setup, one calibration Pod, one block of five Pods; a Pod lives at most 330 s). Results are published after the slots. No archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.
