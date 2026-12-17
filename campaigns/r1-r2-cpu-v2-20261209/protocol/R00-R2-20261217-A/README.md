# R00-R2-20261217-A — revocation latency under polling and watch (R2.2 case 1, R2.11, R1.3 R1–R4)

Frozen protocol of the R series. It is written before any formal slot and quoted by the analysis. The candidate matrices come from
`R00-R1-20261216` (same seed, same hashed order, same agent builds); this series adds the executor, the audit and the classification.

## Question

When the decision that authorises a running Pod is deleted, how long does each agent version take, under each polling interval or under
the watch path, to apply the revocation, to refuse the first new connection and to publish and verify the first revoked evidence? The
indicators are intervals, not points: every delay is reported as `[lower, upper]` milliseconds on the pilot clock, from the request.

## Design

* Arms: `baseline` (v1.0.0 with timing probes only) and `revision` (the revision agent with the S gate required and the same probes).
  Both run with `--evidence-interval=30s --worker-trust-validation=true`. Binary and image digests are fixed in `oci.json`; the
  grid client digest is fixed in `images.json`. The manager of the revision is used for both arms, as in the S series.
* Conditions per arm: polling at 500, 1000, 2000, 5000 and 10000 ms (`--watch-revocation=false`) and watch with a 10 s fallback poll
  (`--poll-interval=10000ms --watch-revocation=true`). `conditions.json` holds the exact flags.
* 240 formal slots in 20 blocks of 12: every block holds each of the 12 (arm, condition) pairs once, in the frozen hashed order of
  `slots.csv` (seed `R00-R1-20261216/cross-over-v1`). Each arm sees both orders of the two 10 s conditions equally often.
* The agent is reconfigured (image and flags) before every slot whose (arm, condition) differs from the live one. A slot is one fresh Pod.
  A revision agent leaves its gate socket behind when it exits and the next agent cannot bind it, so a running revision agent that has to be
  reconfigured is stopped first (its DaemonSet is parked on no node), the socket is removed only when nothing listens on it, and the
  target configuration is then applied; every removal is recorded with the Pod uid in `socket-maintenance.jsonl`. The agent that serves a
  slot has no restart and is ready before the slot starts.
* Twelve calibration slots `RP-01..RP-12` (`pilot.csv`) run first in the series, one per (arm, condition). They are never counted.

## One slot

1. Fresh namespace and Pod (a busybox container that only sleeps), a signed decision for the Pod, the policy applied and verified by the
   agent. Maps before: the explicit rule tables are empty and the cgroup of the Pod is enforced.
2. A static grid client (`rgrid`, fixed digest) started in the container makes one connection attempt every 500 ms to the private
   receiver on the pilot VM, for 241 attempts (120 s), on the worker `CLOCK_MONOTONIC`. Each attempt that succeeds is acknowledged by the
   receiver and logged there with the pilot clock.
3. At attempt 120 (60 s after the grid starts) the pilot deletes the decision (`kubectl delete aiplacementdecision`) and records the begin and
   end of the request. The Pod, the agent and the policy are not touched otherwise.
4. The pilot keeps the grid, the policy watch and the evidence watch for 60 s more. The last signed report before the request is verified
   at the request; that report is re-verified 1, 8, 16, 31 and 60 s after the request; every later report is verified when it arrives.
   The external verifier runs with `--max-age 45s --max-authorization-age 45s`: the agent emits a report every 30 s in every condition, so
   the newest report before the request can be up to 30 s old (the 15 s authorization age of the S series assumes a 2 s report interval).
5. The orchestrator exports the agent stage records of the slot (`R observation` with `via=poll|watch`, `R leaf`, `R key`, `R publication`,
   `cgroup invalidation`), the map snapshots after the window, the cleanup proof and the sealed archive.

## Measurement chain

* Worker instants (attempts, agent stages) are bracketed on the pilot clock by the four-timestamp exchanges that surround them, every 25 ms
  (2 ms around the request). The worker responder (`probe_private_clocks.py`, the campaign script with its lifetime raised from 85 s to 235 s) outlives the 160 s of a slot. A bracket wider than 50 ms or missing for an instant that enters a reported delay (first denied attempt, last success, agent stages) makes the slot non evaluable (`clock_bound`); the other attempts are only placed before or after the request and a wider bracket only moves one into the straddling class.
* A request interval `[begin, end]` on the pilot clock and a worker interval give the delay interval
  `[worker_low - request_end, worker_high - request_begin]`.
* First denied attempt: the first attempt that starts after the request completes and fails with `EPERM`; last success: the last
  acknowledged attempt before it. Revocation took effect between them. The cadence of the probe limits the resolution to 500 ms.
* Agent stages: observation of the deletion (poll cycle or watch event), start and end of the revocation of the leaf cgroup (`RevokeCgroup`
  for the revision, deletion of the matching net keys for the baseline), and the first revoked evidence report (`revokedAt`,
  authorization state, publication, verifier verdict).
* An absence of a refusal in the 60 s after the request is a result (`no_denial`), reported as such; it is never dropped.

## Classification of every slot (`rclass.py`)

* `evaluable`: all witnesses joined. Outcome `denied` (a first denied attempt) or `no_denial`.
* `non_evaluable`: a witness failed. Reasons: `baseline_not_allowed` (any attempt before the request failed or fewer than 100 happened),
  `grid_incomplete`, `clock_bound`, `witness_mismatch`, `stage_missing`, `verifier_missing`, `export_missing`.
* `suspended`: the slot stopped before the grid started; no revocation was requested.
* `anomaly`: an attempt succeeded after a denied one, or the agent or the Pod changed during the window. It holds the series.
* An audit error that matches no rule is `unclassified` and holds the series.

A block is `usable` if at most 20 % of its slots are non evaluable or suspended and none is an anomaly; otherwise it is `inconclusive`,
kept in the counts, and repeated once with new slots. Results report, per condition, planned, realized, evaluable, and the interval
statistics (minimum, median, 95th percentile, maximum of the lower and of the upper bound).

## Segments, cost and publication

* A reservation is capped at 6.50 USD and 21600 s; a block (12 slots, about 2700 s) starts only if it fits. The series continues in
  successor segments from the first unfinished block; each segment is requalified (calibration slots) before its first block.
* Results are published after every slot and at every block boundary. No archive is edited after it is sealed.
* The campaign cap (70 USD, 60 h cumulative, no GPU) applies.

## Development session

The executor was developed and exercised on the same virtual machines on 2026-12-17 between 09:25 and 10:09 UTC (four slots through the
slot driver, one per arm and per kind of condition, and two calibration slots through the executor's own path), on a separate tree and
a separate private directory. Its outputs are not published and no result of it is used. It corrected five defects, all of them described
above: the gate socket left by a stopped revision agent, the watch bookmarks read as policy objects, the authorization age of the external
verifier, the end marker of the grid client, and the lifetime of the clock responder. Calibration slots `RP-01..RP-12` of the formal series
are made again from scratch.
