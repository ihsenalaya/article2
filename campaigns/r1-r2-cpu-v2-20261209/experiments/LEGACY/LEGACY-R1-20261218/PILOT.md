# LEGACY pilot and historical activation endpoint

[The collector](pilot.py) runs on the CPU pilot. [The offline tests](test_pilot.py) use deterministic objects and local mocks. Run `python3 -B -m unittest -v test_pilot test_activation test_e1_check` from this directory. The tests do not contact Kubernetes.

## Workload and timing

The [archived generator](https://github.com/ihsenalaya/article2/blob/v1.0.0/operator/cmd/scale-generator/main.go) ran in a Kubernetes Job. This reconstruction runs on the separate pilot and uses the Kubernetes HTTPS API. The workloads request worker A through the scheduler, each with a single `workload` container executing `sleep 3600`, restart policy Never, no forced runtime class and no mounted service account token. The digest-pinned image must already be on the worker. The historical fixture's runtime-class string in the signed decision is metadata. The experiment does not instantiate a confidential runtime. Verify the actual CPU and audit settings independently.

One thread pool allows up to *N* simultaneous submissions for *N* Pods. Each successful create starts its own placement checks. The submission path queries one Pod up to 120 times, waiting 250 ms after an unsuccessful check. An independent thread lists Pods and policies at 500 ms ticks. It records tick, request and response times, including late receipts. A missed tick is never reconstructed as a measurement. All local elapsed times use the pilot boot's `CLOCK_MONOTONIC`. The timer for a Pod starts just before its create request. Local transport setup and the separate issuer can contribute to the elapsed time.

A newly assigned Pod joins the next signature request. The controller signs batches of at most 32 identities. A 5 ms grouping wait can combine concurrent assignments without waiting for the entire cohort. The pilot posts each decision and patches its status to allow. The decision stage is the start of this request pair when both operations succeed. The archive's Go generator recorded a timestamp after the status update. The journal preserves both boundaries here. No rejected request is retried in place.

## Freeze and follow-up

The primary delay ends at the first **received** policy list with the target UID, audit mode, an active decision and `enforcementReadyAt`. The archived generator used the sampling tick before its two list calls. Both timestamps remain available here. The first list showing node assignment, Pod phase Running and Kubernetes Ready supplies each corresponding stage separately. The submission GET and the Kubernetes watch are retained independently. A later assignment can therefore coexist with an expired submission deadline.

The convergence deadline is the earlier of the configured timeout after submission and the same timeout plus 30 s from the start of the cohort, following the original outer context. The first check with no pending accepted decisions closes the observation early. The frozen result retains one row per requested name, including explicit API rejection, placement timeout, decision failure and failure to observe activation. Broken transport, a failed list, missing joins and an interrupted watch invalidate collection. The pilot preserves the journal prefix and exits without a closure record. The enclosing controller reconciles coverage and decides whether a technical retry is needed.

E4 uses the same activation freeze. The controller then arms the independent 40 s worker interval. Pod, policy, evidence and scheduler watches continue during the controller round trip. The worker's own recorded timestamps define the measurement window. The pilot's `followup` timestamp denotes return from the handshake after the minimum wait. The final snapshot checks coverage of signed watch revisions. It supplies no additional trial or independent report.

## Journal and private channel

The E9 controller transport uses a JSON object per line. A leading `Z` denotes a zlib-compressed, Base64-encoded JSON object. The controller returns one plain JSON line per request. A single thread issues the following calls in sequence.

| Operation | Arguments | Reply |
| --- | --- | --- |
| `slot` | None | Trial identity, namespace, ordered name-to-worker map, pinned image, population, convergence timeout and post-wait |
| `sign` | `items` of name, UID and version 1 | Signed manifests in matching order, carried privately |
| `freeze` for E4 | `freeze_ns`, `post_wait_s`, ordered list of created UID strings | True or an object with `ok` true after the worker observation |

The `pilot` record supplies the boot ID. `origin` marks the start of cohort acquisition. `created`, `assignment_check`, `initial` and `poll` preserve the observation path. `freeze.rows` contains the normalized [activation inputs](activation.py). The parent controller adds independent occupancy, profile, cleanup and journal-completeness evidence. The collector removes object annotations and managed fields from watch objects before publication. It emits only digests of submitted tokens.

Each distinct signed report revision receives one verification attempt against the matching policy generation. The verifier uses the pinned worker public key and 45 s age limits. Receipt and invocation times are distinct. A negative verifier result remains in the journal. `report_snapshot` records the final evidence objects for the named Pods. `closed.verdicts` counts all completed appraisals. Reconcile the raw records, report revisions and verifier outcomes before interpreting the overlap. A signed report alone cannot prove concurrent execution.

## Independent activation replay

Run `python3 -B e1_check.py ATTEMPT` on a directory containing `pilot.jsonl`, `slot.json` and `api-before.json`. [The replay](e1_check.py) rebuilds the submission outcome from the creation and placement records, checks the poll schedule and deadlines, then reconstructs the first observation of each stage. It compares all reconstructed rows with the frozen rows by name. A poll received after the freeze cannot change the denominator or supply an earlier missing stage. The command writes the result to standard output only.

The summary retains the series and attempt identity through the original slot and attempt IDs. Formal E1 results are also checked against [activation.py](activation.py). E4 and four-Pod calibrations use the same stage definitions with their actual population and deadlines. A calibration remains excluded from the formal repetitions even when its slot label matches a planned position. The activation replay does not validate report signatures or establish a common execution window.
