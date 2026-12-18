# Independent public verification for E4

[legacy_verify.py](legacy_verify.py) replays the signed evidence in a closed
E4 journal. The historical E1 activation endpoint has no report requirement.
The original manuscript snapshots and the new deployment journals are
separate collections.

## Run offline

Use Python 3.10 or later and the Python `cryptography` package. No Kubernetes
access, signing key or current wall clock is required. From this directory run

```sh
python -B -m unittest -v test_legacy_verify test_overlap
```

The [test fixture](test_legacy_verify.py) uses the signed fields of revision
247395, selected policy fields of revision 247284 and the original ordered
verifier checks from [R calibration RP-01](https://github.com/ihsenalaya/article2/tree/1e3202b351daf5377fd03a89dc07ac765322ab26/campaigns/r1-r2-cpu-v2-20261209/experiments/R/R00-R2-20261217-A/calibration/RP-01).
The journal envelopes and timing bounds in these tests are synthetic. They
supply no E4 observations.

The caller verifies the archive manifest and preflight identity, then passes
the extracted directory containing `slot.json` and `pilot.jsonl`. The full
replay supplies its own event-specific timing function.

```python
import legacy_verify

checked = legacy_verify.verify(folder, boot_id=worker_boot, project=project)
data.update(reports=checked["reports"], evidence=checked["evidence"])
```

The function returns both arrays for [overlap.py](overlap.py), `audit`
records for each signed revision and `counts` for reconciliation. The caller
must also provide the independent UID roster, lifecycles, clock and watch
coverage, counter observations and window defined in [OVERLAP.md](OVERLAP.md).
A successful signature replay alone cannot establish any of these.

## Source and identity

- Pin the worker A QCPU public key in the script and [pins.json](pins.json).
  An optional `pins_path` changes the file location only. The live key in
  the invocation must agree with the pin. The registered verifier binary
  SHA-256 is `46d155d7484dbb70e96876431c97eed945d2dc869012285c413528ef804e0566`.
- Match names to the slot and to the creation ledger. Require the exact
  recorded policy revision to bind the created UID, worker, target name and
  namespace. For a rejected report, `uid` identifies this ledger entry and
  `reported_uid` preserves the report's own claim.
- Join by report name and Kubernetes resource version. Identical watch
  notifications count once. Preserve all raw lines. Check every signed final
  listing entry against the watched revisions. The final listing adds no
  observations. An unsigned object without a sequence is counted separately.
  The signed watch set and the live verdict set must agree exactly.
- The evidence manifest hashes the exact UTF-8 bytes of the top-level `obj`
  value in the archived watch line. The pilot has removed managed fields and
  annotations. `line`, `policy_line` and `receipt_line` are one-based journal
  indices. `policy_sha256` uses the same archived-object convention. The
  separate `payload_digest` hashes the canonical signed payload.

## Appraisal and timing

The module independently reconstructs the
[signed payload](https://github.com/ihsenalaya/article2/blob/5161f7c6979f37245fca8cea7813a7b158d8e0fa/operator/pkg/evidence/evidence.go)
and reproduces the [registered verifier](https://github.com/ihsenalaya/article2/blob/5161f7c6979f37245fca8cea7813a7b158d8e0fa/operator/cmd/verify-evidence/main.go).
It restores omitted counters according to the signed Go schema and verifies
the SHA-256 digest and Ed25519 signature. This restoration supplies no direct
loss measurements. The registered observation-completeness check uses
`conformance != "incomplete"`. E4 measures losses separately at the worker.

For each receipt the replay compares the invocation, watch receipt time,
exit status, freshness, two verdict booleans and all 23 ordered named checks.
It uses the original Unix evaluation second and 45 s age and authorization
limits. It preserves the full live verdict, including any explanatory text.
Only the named decisions enter the comparison. A negative decision that
replays correctly remains in the results. A missing receipt, inconsistent
revision or replay disagreement invalidates the join. `signature_verified`
counts matching digest and signature pairs. `valid` requires the full
appraisal. `positive` additionally requires `authorized_and_compliant`.
Counts are revisions, while [overlap.py](overlap.py) counts distinct UIDs.

For each valid report, `project(issued_s, received_ns, uid)` must return an
inclusive pair of integer worker `CLOCK_MONOTONIC` nanoseconds within the
specified boot. The signed issue time is a whole Unix second. The receipt is
a pilot monotonic observation. They have different origins and must never be
subtracted. The projection must account for timestamp resolution, the clock
observations, the creation event and causal receipt bounds. The signed issue
second alone cannot locate the precise completion of the signature operation.
The join retains boundary uncertainty. Rejected revisions need no signing
interval and remain listed by digest.

## Negative results exposed by the first 50-Pod E1 deployment

A rejected policy may identify the correct target in its specification and leave the binding empty. In that case the existing verifier omits the optional Pod UID and node checks and fails the three decision ID, decision hash and policy hash checks. The independent replay retains this as an **invalid report** only when its signed UID, node, target and authentic signature independently match the deployment, the policy has an empty binding, the archived verdict fails all three checks and the check-by-check replay agrees. Such a revision contributes zero verified coverage. Missing receipts or altered identities still invalidate acquisition. Every successful revision still requires the complete set of binding checks.

This diagnostic was introduced after observing the first E1 policy rejection and before E4. It does not change any observation, deadline, measured system or eligibility test for success. For E1 the supplementary replay checks all report revisions observed before closure. E1 has no 40 s hold and no report-coverage objective. Empty E1 streams are expected for short trials. The 45 s age test reproduces the configured verifier with its recorded wall clock and whole-second inputs. The separate timing analysis classifies signatures against the E4 interval.
