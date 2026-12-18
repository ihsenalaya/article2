# E78-R2-20261218-B — cost of RuntimeGuard (E7) and RuntimeGuard, Tetragon and KubeArmor on their common functions (E8) (R1.4)

Frozen protocol of the E78 series. It is written before any formal slot and quoted by the analysis.

## Questions

* **E7.** What does RuntimeGuard cost, in throughput, latency, CPU and memory, when five applications run their legitimate workloads under the policy that E5 derived for each of them, compared with the same applications on the same worker with no tool?
* **E8.** On the functions that RuntimeGuard, Tetragon and KubeArmor have in common (refuse the execution of programs that are not on an allow list; refuse the opening of two named files), (a) do the three tools refuse the same operations, and (b) what does each of them cost on the same workloads, compared with no tool and with each other?

The comparison is on what the three tools can all do. It is not a comparison of their full feature sets and makes no claim about other policies, other applications, other kernels or other versions.

## Configurations

All configurations run on the same worker (worker A, Standard_D8s_v7 (8 vCPU), kernel 6.8.0-1064-azure, containerd 2.2.1), one at a time. A tool that is not under test is not running (RuntimeGuard is parked, Tetragon and KubeArmor are removed).

| Id | Configuration | Policy in force | RuntimeGuard flags |
|---|---|---|---|
| C0 | reference, no tool | none | – |
| C1 | RuntimeGuard, every function it has | the policy frozen by E5 for the application (executable allow list, file deny of two files, IPv4 egress allow list by address and port, device allow list) | `--poll-interval=100ms --evidence-interval=10s --watch-revocation=true --worker-trust-validation=true` |
| C2 | RuntimeGuard, common functions only | executable allow list and the deny of the same two files; **no network rule** (egress allowed), no device rule | `--poll-interval=100ms --evidence-interval=10s --watch-revocation=false --worker-trust-validation=true` |
| C3 | Tetragon 1.7.1 | `TracingPolicyNamespaced`: LSM hook `bprm_check_security` with `NotEqual` on the allow list and `file_open` with `Equal` on the two files; actions `Post` then `Override` (error −1) | – |
| C4 | KubeArmor 1.7.8 (BPF-LSM enforcer) | `KubeArmorPolicy` Allow (process: the allow list; file: `/` recursively) and Block (file: the two files); namespace annotations `kubearmor-policy=enabled`, `kubearmor-file-posture=block` | – |

**What "common" means.** The executable allow list of an application is the list of E5 without `/usr/bin/env` (the environment of the compiler is set in the Pod specification, so the busybox applet `env` is not needed). The two denied files are the fake credential file and the fake protected file of E6.
Tetragon and KubeArmor compare the executable *after* resolving symbolic links, so the allow list given to them holds the resolved paths (`resolved.json`, frozen from the application images); on busybox-based images every applet resolves to `/bin/busybox`, which is allowed by the same entry in the three tools. RuntimeGuard judges the name
given to `execve`. The network is **not** a common function (KubeArmor has no per-address egress rule), so C2 has no network rule and the network cases of E6 are not part of E8. Node-trust validation cannot be switched off in this build of the agent (it refuses to start), so it stays on in C2;
the revocation watch is switched off in C2. The 100 ms poll and the 10 s evidence interval are those of C1.

## Applications and workloads

The five applications and images of E5 (Nginx, PostgreSQL, Redis, CPU inference server, Go compiler), one Pod per slot, on worker A, started by `kubectl exec` inside a `sleep` container of the pinned image (`imagePullPolicy: Never`). Each slot has a **warm-up** (6 s) and a **timed load** (about 30 s, chosen so that the sampled CPU window is long against the tool's own periods):

| Application | Load (client) | Reported figure (higher is better) | Latency |
|---|---|---|---|
| Nginx | `wrk -t4 -c64 -d30s` with the request mix of E5, from a second Pod on the same worker; Nginx runs 4 worker processes | requests/s | p50, p99 |
| PostgreSQL | `pgbench -c8 -j2 -T30`, select-only (80 %) and TPC-B-like (20 %) | transactions/s | mean |
| Redis | `redis-benchmark -c30`, SET/GET/INCR, 128-byte values, 1 300 000 requests each | mean requests/s of the three | mean p50, p99 |
| Inference | `e78_infer.py`: seeded `/predict` requests on one connection for 30 s against the model server of the Pod, every answer checked against the local evaluation of the model | requests/s | p50, p99 |
| Compiler | six builds of `cmd/gofmt` from an empty build cache (`go clean -cache` before each); the first is a warm-up, the five others are measured | builds/min | – |

Every load ends with its own success criterion (no error, no non-2xx, no failed transaction, all inference answers checked); a slot whose load fails is not evaluable.

## Slots

Two kinds, one Pod each, in the order of the roster (`slots.csv`):

* **perf** — the application runs its warm-up and timed load. Six sentinel probes run in three phases (`native` before any rule exists, `policy` once the rules are in force, `after` once the load ended): the allowed program of the application (X0) and a harmless file (F0) as controls, the forbidden witness program (X1) and the fake credential file (F1). Under a tool, the first forbidden program must be refused before the policy phase starts
  (arming: up to 60 rounds, 0.5 s apart), and X1 and F1 must be refused before their effect in both later phases; otherwise the slot did not measure the configuration and is not evaluable (`rules_not_effective`). CPU and memory are sampled around the timed load.
* **probe** — the witness probes of E6 for the common functions (the four execution cases X1–X4 and the five file cases F1–F5, with X0/F0 controls before and after), natively and then under the rules; no network case. Probe slots run for C2, C3 and C4, once per application.

A unit is one pass of one configuration over the five applications (five slots, in a seeded random order). Units: the three probe units (`P-C2`, `P-C3`, `P-C4`, in a seeded random order), then `Bnn-Cx` for each block `nn` and each configuration (the five configurations in a seeded random order inside a block).
The configuration is switched at the start of a unit (install or removal of a tool, RuntimeGuard flags); a switch that is interrupted starts again from nothing. Every slot records the configuration and the programs loaded in the kernel before it starts, and the audit refuses a slot in which another tool ran or the tool's Pods changed.

## Probes and verdicts

The probe helper, witness program, cases, effects checked independently of the tool (marker file on the host, bytes read, hash of the protected file) and classes are those of E6. One change, disclosed: the helper reports a refusal (`D`) for `EPERM` **or `EACCES`** (KubeArmor refuses with `EACCES`, RuntimeGuard and Tetragon with `EPERM`); every refusal is still checked against the independent effect and against the native phase of the same slot, where the same operation must work.
Classes: forbidden cases `refused_before_effect`, `forbidden_effect`, `inapplicable`, `witness_failed`; controls `ok`, `refused` (a false refusal), `witness_failed`. A forbidden effect, a false refusal and a discordance with the tool's own counters are findings, never reasons to exclude a slot.

**Predictions** (written before any formal slot). RuntimeGuard (C1, C2): every forbidden case of the common functions is refused before its effect, as in E6 (execution is judged by the name given to `execve`/`execveat`, file opens by the resolved path); the counters of its signed reports equal the refusals the helper saw. Tetragon and KubeArmor: **no prediction** is made, the series reports what each of them does.
A development session on the same bench (disclosed below) showed, on three probe slots, that the memory-file execution case X3 (`memfd_create` then `execveat` with `AT_EMPTY_PATH`) was not refused by Tetragon and KubeArmor while the other eight cases were; that observation is not a prediction and the formal slots decide. A prediction that fails is a finding, never a reason to exclude.

**Arming.** Rules of the peer tools are created asynchronously and their hooks do not become effective together (in the development session the Tetragon `file_open` program was effective seconds after its `bprm_check_security` program). Before the policy phase the pilot therefore probes the forbidden program (X1) and the fake credential file (F1) until each has been refused once, at most 60 rounds 0.5 s apart; the arming probes are recorded and counted with the refusals.

Counters of each tool, compared with the refusals the helper saw (arming probes included): RuntimeGuard — signed `execDenied` and `fileOpenDenied`; Tetragon — the override counter of the policy and the `process_lsm` events exported for the Pod (the development session showed several events per refusal, so the override counter is the count and the events are reported); KubeArmor — `Block` alerts of the relay for the Pod.

## Cost measures

* **Throughput and latency** from the recorded output of the load (the audit recomputes the figures from the saved command outputs; the independent review recomputes them again).
* **CPU and memory** from two samples of the worker around the timed load: host busy fraction (all CPUs, `/proc/stat`), CPU seconds and resident memory of the cgroups of the tool's Pods on the worker (RuntimeGuard agent; Tetragon agent and its runtime-hook Pod; KubeArmor daemon) and of the application Pod. The control Pods of the tools (RuntimeGuard operator, Tetragon operator, KubeArmor relay) run on the control plane and are not counted. The figures of a tool's Pods are its **user-space** cost: the BPF-LSM programs of the three tools run in the kernel on the thread of the process that makes the call, so their CPU time is charged to the application's cgroup and to the host, and shows in the throughput and in the host busy fraction, not in the tool's Pods.
* **Programs** loaded in the kernel before and after each slot (`bpftool prog list`): count and types.

## Design and sample size

Each **block** runs the five configurations once on each of the five applications (25 slots), configurations in random order, applications in random order inside a configuration. A difference is taken **inside a block** (`d = 100·(perf_X / perf_Y − 1)`), so slow drift of the shared Azure host cancels to first order.
The interval is the 95 % Student interval of the mean of `d` over blocks; the figure for all applications first averages the five applications of a block (equal weight) and takes the interval over blocks.

**Number of blocks: 4.** The time of the experiment is the constraint: one slot takes about 95 s, a block of 25 slots about 45 min, and the author's limit for one experiment is under four hours, so the series is four blocks after a first design of seven (fixed from a development session and abandoned before any formal slot of this series; series A, below, ran under the seven-block design). What must be shown is of two kinds. The refusals (E8) are mechanisms, not samples: one slot per tool and application settles them. The costs (E7, E8) are differences of throughput between configurations, taken inside a block. In the development session PostgreSQL, Redis, the compiler and the inference client repeated within about 1 %, so their paired differences have a standard deviation of 1 to 3 points; the 95 % Student half-width of four blocks is then about 1.6 to 4.8 points for each of these four applications (t = 3.18 with three degrees of freedom).
Nginx (pod-to-pod traffic through the node's virtual network, softirq and scheduling placement) varies by about 10 % from one Pod to the next whatever the load (2 workers/16 connections, 4/64 and 8/128 were tried: 10 to 12 % each), so its paired difference has a standard deviation of about 15 points and its interval at four blocks is about ±24 points; it is reported as it is and cannot support a cost claim, and the five-application mean (SD about 3 points, half-width about 5 points) is dominated by it. The effects expected from the development session are large (RuntimeGuard about −12 % on the inference client, KubeArmor about −30 %, Tetragon about 0), so four blocks can separate them; **a difference smaller than the interval is reported as not distinguishable from zero at that precision, and the number of blocks is not increased after the data are seen.** The per-application intervals are reported as such.
A block whose slots are not all evaluable is not dropped: the missing positions are counted, and the pairs they would have made are left out of the intervals (listed in the report).

## Classification and retries

`evaluable`; `non_evaluable` (`generation_not_active`, `rules_not_confirmed`, `rules_not_effective`, `task_failed`, `operations_missing`, `witness_missing`, `slot_incomplete`, `export_missing`); `suspended`; `anomaly` (agent, tool or Pod replaced, worker rebooted: holds the series). An unclassified audit error holds the series.
A slot that is not evaluable is tried once more (`-r2`), both tries kept.

## Calibration

Eight calibration slots (`pilot.csv`, never counted, kept) run first in the same reservation: one performance slot of every configuration, each on another application, and one probe slot of each probed configuration. They prove the whole path on the bench before the formal roster starts.

## Disclosed deviations and limits

* **KubeArmor 1.7.8 as shipped does not enforce on this bench.** Its manifest was rendered from the chart and patched: `hostPID: true` and the host `/proc` mounted at `/host/procfs` on the daemon (otherwise the namespace identifiers stay 0 and policies are reported as "untracked"); the controller, its webhook and its TLS secret are removed (not needed, the policies are applied directly); the relay prints alerts to its standard output. The default alert throttling stays on.
  The namespace annotations above are required for an Allow list on processes to be enforced. KubeArmor's denial is `EACCES`, not `EPERM`.
* Tetragon needs the `Post` action in addition to `Override` to export the refusals as events; without it only the override counter is incremented. Its policy is namespaced and selects the Pod by label.
* Both peer tools compare resolved paths (see above); a policy written with names (RuntimeGuard) and one written with resolved paths (Tetragon, KubeArmor) are equivalent for the images of this series only because the allowed names resolve to the same binaries.
* Tool images are pinned by digest and loaded into the node from the pilot; no tool is pulled during a slot. The tools are installed only for their own passes.
* The worker has 8 vCPU and the load generator of Nginx runs on the same worker, so absolute figures are not comparable with other machines; differences are what the series measures.
* A **development session** on the same bench (all configurations and applications, a complete block and a repeat, on the same code) precedes the freeze; it fixed the number of blocks and the defects listed in the README of the results. Its outputs are not part of the results and are not published.
* Host clock source, lease, stop guard and archive sealing are those of the previous series of the campaign.
* **This is the second series of the design.** Series `E78-R2-20261218-A` (seven blocks, 190 slots, a lease of 9 h 10 min, whose per-lease caps were raised for it) was stopped after 25 of its 190 slots (the three probe units and two blocks units, all evaluable) because the publication of a unit was refused when another actor had pushed to the same branch; the controller did not handle that case and closed the lease cleanly (virtual machines deallocated, bench restored, 0.8 USD). Its sealed ledger and records are kept as an interrupted series and are not pooled with this one. The first launch of series A was also refused once, before any machine was started, by the 6 h per-lease limit of the reservation module and of the release guard; A's tree raised those limits. This series needs a lease of 5 h and runs with the limits of the previous series. Before this series the publication helper was changed to rebase on the remote branch and retry, and the final restoration check was changed to read the RuntimeGuard maps (it read a tool-agnostic inventory that has no maps). The cumulative campaign cap (70 USD, 60 h), enforced by the allowance ledger, is unchanged.

## Not performed ("non réalisé")

* Network enforcement as a common function (no per-address egress rule in KubeArmor); KubeArmor's and Tetragon's other enforcement modes (AppArmor enforcer, Tetragon `Sigkill`, network policies); RuntimeGuard's device rules and revocation as a *compared* function (they are part of C1 only).
* Several nodes, several tool versions, other kernels, other workloads than the five of E5, concurrent Pods, a loaded control plane.
* Latency tails above p99; energy; the cost of installing a tool or of the first policy.

## Cost and publication

One reservation for the whole series (5 h, expected use about 3 h 40 min; the host clock drifted 0.25 s in 4 h in the previous series, against a tolerance of 5 s). Results are published after the slots; no archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.
