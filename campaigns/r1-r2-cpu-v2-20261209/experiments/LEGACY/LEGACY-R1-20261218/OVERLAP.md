# Historical E4 · Concurrent execution and verified report coverage

## Scope

[overlap.py](overlap.py) evaluates one new E4 attempt under R2.12. This is a proposed offline analysis for the five reruns. It cannot reconstruct missing container lifetimes from the historical evidence. The unit is a fresh deployment of 100 Pods, each running one application container with `sleep 3600`. Keep the five individual results. A quiet container can run throughout an interval without emitting a monitored event.

The collection plan must fix the window before observing outcomes. After convergence or timeout, arm the worker to observe **40 s** from a recorded start on that worker. Preserve the trigger, the gap from convergence or timeout, the worker acknowledgement and the original plan. Use the same rule for every repetition. Never move or shorten the window to include a late container. Retain the full application lifecycle trace, API watch and verifier receipts outside the measured worker before cleanup.

## Input contract

Supply one UTF-8 JSON object per attempt. All times are nonnegative integer nanoseconds on the same worker's `CLOCK_MONOTONIC` within one boot. Exact timestamps use equal lower and upper bounds. Event bounds are inclusive. Measurement and trial windows are half-open. Derive event bounds locally whenever possible. For a remote observation retain the original times and the event-specific offset interval, including drift and timestamp granularity, then project its uncertainty into worker time before analysis. A verifier's receipt time cannot stand in for signing time.

| Field | Required contents |
| --- | --- |
| `schema`, `clock` | `legacy-e4-v1`, `CLOCK_MONOTONIC` |
| `attempt`, `node`, `boot_id` | Stable nonempty strings. Repeat all three in each lifecycle, verifier receipt and counter read. |
| `trial_ns` | Pair spanning the attempt from before workload creation through observation close. |
| `planned_ns`, `window_ns` | Worker time of the recorded plan and the pair `[L, R]` with `planned_ns < L` and `R − L = 40,000,000,000`. The pair must fit inside the trial. |
| `uids` | Array of 100 distinct Pod UIDs from the independent creation ledger. Keep every UID, including unscheduled Pods. |
| `lifecycles` | Array with one complete worker record per UID. |
| `watch_complete`, `watch_ns` | Boolean and start/end pair for gap-free report collection covering the entire trial. Reconcile all watch revisions and the final listing before marking complete. |
| `evidence` | Array of `{uid, sha256}` from the independent evidence archive for this attempt. Each digest is the lowercase SHA-256 of one exact archived revision. Preserve duplicate watch notifications in the raw log and deduplicate identical revisions for this manifest. |
| `reports` | Array with exactly one verifier receipt per digest. An empty array records observed absence only when the evidence manifest is empty and collection is complete. |
| `before`, `after` | Two direct reads of the same worker's cumulative event counters bracketing the fixed window. |

### Lifecycles

Each record contains the three origin fields, `uid`, `complete`, `observed_ns` and `spans`. The observation must begin by the trial start and extend through R. Set `complete` to true only after reconciling all application container starts, exits, restarts and any gaps in the worker stream. An empty span array requires affirmative evidence of no application container execution during observation. A missing trace cannot establish that fact. Preserve node assignment, status transitions, policy activation, restart counts and termination reasons in the accompanying per-UID records.

Each span represents one continuously running application container. Supply its full unique `cid`, start bounds `start_ns`, end bounds `end_ns` and `end_kind`. Use `exit` for a measured exit. Use `observed_running` only for the last container if the worker confirms continuous execution through a final observation whose lower time bound reaches R. Preserve the independent process identity and start marker. Two periodic Pod status snapshots alone cannot establish continuity. Order spans by time. Ambiguous overlapping identities, a reused CID and an unresolved early end of observation invalidate the join.

For `[s_lo, s_hi]` and `[e_lo, e_hi]`, a UID contributes to **running** when one CID has `s_hi ≤ L` and `e_lo ≥ R`. If only `s_lo ≤ L` and `e_hi ≥ R` hold, the result is indeterminate. Otherwise the UID falls short of continuous execution. Consecutive CIDs never combine to satisfy this criterion. The count is a lower bound for full-window simultaneity. It is independent of the report counts.

### Reports

Each receipt contains the origin fields, `uid`, `sha256`, `verdict` and, for verified revisions, `signed_ns` bounds within the trial. The latter describe the signing event. Archive publication and receipt separately. Derive the attempt and UID from the deployment ledger, the report and the associated policy. A name prefix alone cannot establish this binding.

Run the external verifier with the authenticated node public key and the corresponding policy. Preserve the exact report bytes, policy, verification time, options, verifier identity and full JSON verdict. The verdict supplies boolean `valid` and `authorized_and_compliant`, plus `checks` with unique `name` and boolean `passed`. Include the full list and enforce the signature, UID, node, policy and decision checks named in `REQUIRED_CHECKS`. Recompute the receipts from the archive as a separate validation step. This join checks their consistency and identity. It assumes the upstream collector and verifier supplied the actual archive digests, bindings and results.

- `verified_trial` counts UIDs with a valid signed report in this attempt.
- `verified_window` counts UIDs with a valid report whose entire signing interval lies in `[L, R)`. A boundary-straddling interval alone contributes to `verified_window_indeterminate`.
- `running_and_verified_window` is the intersection of definite full-window execution and definite report coverage. Each UID contributes at most once.
- `positive_window` requires both verifier booleans on the same in-window report. Signed coverage and positive authorization answer different questions. Rejected reports remain visible by digest.

### Counters and decisions

Both reads carry the origin fields, a stable string `map_id`, `read_ns` bounds and explicit unsigned integers `generated`, `emitted` and `dropped` summed across CPUs. Archive the raw per-CPU reads. The first read must finish by L and the second must start at or after R. Report the actual bracket alongside node-wide deltas. A nonzero drop count may include activity outside the workload. Record the residual `Δgenerated − Δemitted − Δdropped` for inspection because the three counters can be read at different instants. Keep the values as measured. Missing fields, decreases or a replaced map preclude a valid delta.

Run from this directory with Python 3 and the standard library.

```sh
python -B -m unittest -v test_overlap
python -B overlap.py ATTEMPT.json
```

Exit 0 returns one evaluable JSON summary with aggregate counts and per-UID classifications. Retain genuine shortfalls, failed verifier decisions, observed losses and timing uncertainty. Exit 2 reports invalid input. Preserve that attempt and diagnose the failure against the raw records. Recover missing joins from sealed observations when possible. A missing UID at creation also requires a separate deployment outcome in the E1 ledger. Repeat only confirmed technical failures under a new attempt ID. The script cannot validate the original plan commitment, certify collector completeness, establish deployment eligibility or authorize a rerun. [test_overlap.py](test_overlap.py) constructs synthetic fixtures in memory for unit tests only.
