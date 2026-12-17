# E3-R2-20261217-B — updates of a signed decision during execution (R1.4 E3)

Frozen protocol of the E3 series. It is written before any formal slot and quoted by the analysis.

## Question

When the signed decision of a running Pod is replaced, **how long does it take before the new policy is the one that decides, how many of the submitted replacements are applied
when they come faster than the system can follow, and what does a workload see while the policy changes?** The question is about the update path (API server → operator →
policy object → agent → kernel rule tables), not about what a policy allows.

## What is measured

Two signed decisions alternate: version 1 is policy **A**, version 2 is policy **B**, version 3 is A, and so on (odd = A, even = B; the letter comes from the signed version, never from a kernel map).

* Policy A allows the three witness operations and refuses everything else of their class (allow entries, default deny). Policy B refuses them (deny entries, default allow).
* A witness *triple* is: read the file `/rgr/f/f01`, execute the program `/rgr/x/emark`, open a TCP connection to the echo server of the pilot VM (outside the Pod). A triple is
  `AAA` when the three had their effect (decided by A), `DDD` when the three were refused with `EPERM` and had no effect (decided by B), and a **hybrid** otherwise (the operations of one
  triple were not decided by the same policy: an update caught in the middle of its application). Another failure than `EPERM` is reported as such (`x`).
* A client runs in the Pod from before the first policy exists and executes triples without a pause (about 650 per second), recording run-length intervals of identical patterns with
  its own clock. The server outside the Pod logs every connection by a nonce, which is the independent witness of the network operation.
* During each level the pilot replaces the signed decision (a JSON merge patch on a persistent connection to the API server) at the frequency of the level. All decisions of a level are
  signed before the level starts (the signature time is not part of the delay) and their hashes are archived.
* The pilot watches the policy object derived by the operator and the signed evidence, and appraises each signed report with the independent verifier (a separate unprivileged process).

Per update the audit derives: the time before the operator shows the version in the policy object (`submit_to_policy`), the time before the status reports it as applied
(`submit_to_applied_status`), and the time before the client sees the corresponding change of decision (`submit_to_first_effect`). At the end of each level it checks that the kernel
rule tables equal exactly what the policy of the last version reported applied implies.

Clocks. The client runs on the worker, the pilot on another VM. The offset between the two clocks is bounded from the receipts of the first and last triple of every run (a connection
is received by the pilot inside the interval that the client recorded for it); the audit requires a consistent bound and uses its middle. The width of the bound is reported with the results.

## Design

* Agent configuration `poll-100`: policies are re-read every 100 ms (`--poll-interval=100ms`), evidence every 10 s, revocation watch and worker trust validation on. The default of the agent is
  5 s; 100 ms is chosen so that the agent is not the limit of the measure and the delay of the rest of the path is visible. The agent configuration is the only change from the
  earlier series and it is identical for every slot. There is no baseline arm.
* Three levels, one after the other in **one Pod**: 0.1 update per second for 120 s (12 updates), 1 per second for 120 s (120), 10 per second for 60 s (600).
* A native control comes first, before any policy: 3 s of triples without a policy. Every triple must be `AAA`, otherwise the slot is not evaluable.
* One calibration slot `EP-01` (Pod number 11, shorter levels: 0.1 Hz for 25 s, 1 Hz for 10 s, 10 Hz for 10 s) precedes the formal slot and is never counted. One formal slot `E3-001`.
* **Sample size, chosen by the author as the smallest that answers the question** (the author asked for the minimum necessary, without waste). The question asks for the delay of an update, the share of
  updates that are applied at each frequency, and whether intermediate states occur. A single Pod is enough because the quantities are properties of the mechanism, read from
  many events in one run (12, 120 and 600 updates; about 200,000 witness triples), not rates to be estimated across Pods. The frequencies are the three that bound the behaviour:
  slow (each update finds the system idle), at the pace of the polling, and well beyond it (the system cannot follow). The development session (two complete Pods, not counted) gave the same
  qualitative result twice (see below), so no further repetition is planned. If the formal slot is not evaluable it is tried once more (`-r2`), both tries kept. A conclusion about
  other rates, other polling intervals, other clusters or other builds is not drawn.
* The levels are not all timed the same: the 12 updates of the slowest level give a median and a maximum, not a percentile; the 99th percentile is meaningful for the 120 and 600 updates only. The tables say so (`n`).

## Verdicts, integrity and what is a result

Integrity (a failure makes the slot non evaluable): the slot is complete; the agent and the Pod did not change; decision 1 was active (policy equal to A, kernel tables equal to
the tables A implies) before the first level; the native control gave only `AAA`; the connections received by the server equal the connections that the client saw succeed and none of
those it saw refused; every level has its updates, its client records and its end-of-level kernel tables, which equal the tables of the version reported applied by the status; the clock bound is consistent;
the signed decisions are the ones the issuer minted.

Results (never a reason to exclude): the number of updates accepted by the API server, shown by the operator and reported applied; the three delays; the switches of decision seen by the client;
the hybrid triples with their patterns and their position; the share of the time during which the decision in force differs from the latest submitted one; whether the last submitted version is the
one in force at the end of the level; the verdicts of the independent verifier (informational). Unfavourable results are kept.

## Classification

`evaluable`, `non_evaluable` (`generation_not_active`, `rules_not_confirmed`, `operations_missing`, `witness_missing`, `slot_incomplete`, `export_missing`), `suspended` (stopped before the first
level), `anomaly` (agent or Pod replaced; holds the series). An unclassified audit error holds the series.

## Not performed ("non réalisé")

* A per-operation trace of which kernel hook handled each call; the attribution of a decision to a policy letter rests on the effect witness and on the signed version.
* Verification of **every** generation by the independent verifier: only the generations that a signed report names are appraised (a report every 10 s); the others are not.
* A per-update measure of the delay at 10 updates per second: the system coalesces updates, so the switch seen by the client cannot be matched to one submitted update. The share of time in force of
  an older decision is reported instead.
* Update rates other than 0.1, 1 and 10 per second; several agent polling intervals; several Pods; other clusters.
* A cross-machine clock offset finer than the bound described above (no hardware timestamping).

## Cost and publication

One reservation covers the series (setup, one calibration Pod, one block of one Pod; the Pod lives about 6 min). Results are published after the slot. No archive is edited after it is sealed. The campaign cap
(70 USD, 60 h cumulative, no GPU) applies.

## Earlier attempt

`E3-R2-20261217-A` used the same protocol, tooling and sample size. Its calibration slot `EP-01` was evaluable. Its formal slot `E3-001` was stopped about five minutes after its start, during the third level, by the idle limit of the lease supervisor
(300 s without a new durable stage of the acquisition): the controller recorded a stage after each slot, and a slot of this series lasts about seven minutes. The supervisor stopped the controller, the lease was released and the three machines were
deallocated and verified. The partial files of the Pod (updates, policy watch and client records of levels 1 and 2 and part of level 3) were collected and are kept with that series; the slot has no `complete.json`, was never audited and produced no result. Series B is the
same experiment in which the controller records a durable stage at every signed batch and every end of level (the stage count only; no limit or criterion changed). Nothing else in the experiment changed. Both series are kept.

## Development session

A development session of about 25 minutes was run on the same bench on 2026-12-17 (21:13–21:38 UTC) with the revision build and the calibration Pod number 11 (outside the formal range), three times.
It found and fixed defects of the experiment tooling only: a watch connection that was closed from another thread and kept the pilot from exiting, and a liveness flag that was read after the threads had been
stopped (two attempts did not end in an evaluable slot for that reason). The third attempt was complete and audited. Observations, disclosed so that the formal series is read with that knowledge:
the delay between the replacement and the operator showing the version, and between the replacement and the change seen by the client, were of the order of 0.1 to 0.25 s at 0.1 and 1 update per second; at 10 updates per second the
operator showed only about a third of the versions, the status reported only a few as applied, and the client saw few changes; short hybrid triples occurred at switches. Those Pods are not counted and not
published as results. The development tree is not part of the repository.
