# E9 supplementary activity audit

The registered outcome requires at least one successful open in **every**
second of the measurement window, together with the Pod and policy checks.
This supplement preserves that outcome. It also distinguishes a generator
that kept attempting operations from one that kept completing them.

Run the following commands offline from the published E9 experiment
directory, with Python 3.10 or later and a new destination directory.

```sh
python3 -B -m unittest -v test_audit_activity
python3 -B audit_activity.py . /tmp/e9-activity
```

Only formal attempts with a closed result marked `ok` enter these tables.
The roster sets the denominator for the reported progress count. Pilot,
excluded and unstarted slots stay in the main campaign accounting. A
successful audit of a partial collection does not establish completion.
Use only a destination produced by a successful command.

## What the tables measure

- **by_trial.csv** gives counts per deployment. **by_uid.csv** gives one
  row per requested UID. A binary field in a UID row becomes a count of
  matching UIDs in a trial row. The `eligible` column combines Running,
  Ready, stable identity, no restarts and the initial applied policy checks
  recorded in the primary UID table.
- **attempted_any** and **attempted_every** require at least one attempted
  open during the whole measurement window or in every second, respectively.
  **successful_any** and **successful_every** apply the same rules to
  successful opens. The suffix `_eligible` additionally requires eligibility.
  The suffix `_eligible_signed` also requires a matching, signature-verified
  report received during the window. Thus `successful_every_eligible` and
  `successful_every_eligible_signed` reproduce `active` and `signed`. A UID
  with a successful operation somewhere in the window may have had a long
  interruption. The relaxed counts cannot establish sustained availability.
- **adverse_seconds.csv** contains every measured UID-second with zero
  successful opens, at least one missed offer, a failed open or a close error.
  Seconds are zero-based. First and last no-success seconds include entirely
  missed bins. First and last error seconds cover failed opens and close
  errors. A blank boundary means no such second. The first and last indices
  may span disjoint episodes. Per-trial `uid_…_seconds` columns sum
  UID-seconds across Pods. Missing the scheduled opportunity is distinct from
  an attempted operation returning an errno. The errno histogram counts open
  failures only. Close errors have a separate count.
- **verifier_failures.csv** preserves each failed check, including the
  diagnostic and the preceding decision request for that Pod. It also
  reports missing, unbound, invalid or nonpositive verdicts without a failed
  check. Filter `issue=failed_check` to count failed checks and deduplicate
  by attempt, UID and report resource version to count affected reports.
  `signature_check_passed` is the verifier's cryptographic check.
  `signature_verified` additionally requires the primary report binding.
  A correct signature alone establishes neither validity nor compliance.

The verifier table retains receipts outside the measurement window.
Counts in the other tables include checks on reports received within the
half-open pilot interval only, even when verification ended later.
Pilot times ending in `_ns` use the pilot monotonic clock. Elapsed fields
subtract its scheduled measurement start. The latest request is the last
one begun before receipt. Its observed policy activation can be later than
the receipt. This temporal association does not identify a cause. The
worker-local boundaries in the activity tables use a different clock.
Compare relative bin positions descriptively and use the registered clock
analysis for uncertainty before inferring cross-host order.

## Integrity and scope

The script checks the archive and member digests, the published UID and
event tables against their archived copies, the slot and metric records,
and the verified cleanup marker. It reconstructs the expected Pod names,
namespace, worker allocation, global indices, generator schedule and start
under the arming offset. It cross-checks the creation response and Pod
watch against the UID table, generator UID, exact probe log path, version
2 handshake, and generator digest recorded at preflight. The digest of
the original CRI text is retained for traceability. The public telemetry
contains parsed records, so this audit cannot independently recompute
that digest from the original log bytes.

The primary replay remains responsible for policy and signature appraisal.
The supplement uses the recorded readiness and binding decisions and
cross-checks the signature result, UID, report revision and receipt times.
It reconciles operation totals and the primary denominators with the
published result. The script processes one deployment at a time, streams
the pilot journal and reads one size-bounded worker load record at a time.
