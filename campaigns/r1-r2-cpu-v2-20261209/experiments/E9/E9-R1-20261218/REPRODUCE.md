# Reproducing E9

Run from a checkout of this E9 directory. Use Python 3.12 with cryptography (final replay environment 3.12.14 and 51.0.1) for the public verification. Install ReportLab 4.4.9 and the fonts listed in [PDF.md](PDF.md) for the PDF export. Use a fresh output directory.

```sh
python3 -B integrity.py
python3 -B -m unittest discover -s . -q
python3 -B bundle.py ../e9-replay
python3 -B integrity.py ../e9-replay
```

Use a checkout with Git line-ending conversion disabled. The SHA-256 file covers the frozen package, including per-attempt receipts. It omits itself and the rolling timestamped Git checkpoints. The final command compares every generated result byte for byte, including PDFs, on the same platform with matching fonts and library versions. The separately published publication.csv lists independently checked remote commit IDs through the pre-final checkpoint, in UTC. The final commit cannot list its own ID.

With only the scientific dependencies installed use `python3 -B bundle.py ../e9-replay --no-pdf`. This still generates the vector SVG figures. The full byte comparison requires PDFs. The replay makes no calls to Azure, Kubernetes, GitHub or SSH. No scheduler keys, worker keys or cluster configuration are required. The offline unit tests use enrolled public keys and synthetic inputs. Any collector modules referenced by tests must remain inert.

The full bundle expects every session to have closed. The program fails on a partial archive or inconsistent evidence. An incomplete roster produces status 2. When all trials are present, it checks reservation closure and confirms that the only included trials are three distinct deployments in each of 16 configurations. The submission order uses reservation then release time. Random attempt suffixes can put an interrupted attempt after its retry in directory order.

## Outputs and interpretation

- `closure.json` and `analysis/coverage.json` give planned, attempted, evaluated and excluded counts. `attempts.jsonl` contains every formal attempt. `analysis/trials.csv` links individual observations to the roster. `analysis/stats.csv` identifies the attempts behind each interval. Empty cells remain undefined. In particular there is no signed-to-active ratio for a zero denominator and no update delay in U0.
- `deployment.csv` and `deployment_stats.csv` are the reviewer cross-check. The any-success count uses the nominal interval, the all-seconds count uses the registered sustained endpoint, and the common count uses the guaranteed cross-machine overlap. The signed subset of each count also needs a signature bound to the policy and UID. See [activity accounting](ACTIVITY.md). The offered rate per Pod is the total divided by requested population. Integer scheduling can change that share between seconds.
- `activity/` contains UID-level summaries, failed operations by second and verifier diagnostics. The [clock supplement](TIMING.md) writes `timing/`, including a row per decision and bounds per worker. The original `events.csv` of each attempt retains every receipt, including reports. `verification.jsonl` and `verification_totals.json` include preparation and follow-up. `exceptions.jsonl` contains the negative or conflicting watch records. Use the status, pilot and in-window flags to restrict those records. The [independent verifier](VERIFY.md) also supports exporting every check.
- `association/` describes refusals for updated and unchanged UIDs and relates them to worker-local activation marks. See [the definitions](ASSOCIATION.md) for the subset with exactly one update.
- `figures/` links the deployment tables to the underlying statistics. The [trend diagnostics](TRENDS.md) in `trends/` distinguish the separate population ranges and exclude the two-worker placement from single-worker fits.
- `reservations.csv` uses each session's measured reservation time and registered hourly prices. This provides a conservative estimate, including allocation and release time. It is separate from billing.
- `checkpoints/verified/` contains the contemporaneous verification receipts. Run `python3 -B check_trial.py . ../public-checks` for the public part alone. The extra `issuer_checks` fields were produced in a separate custodian check. [replay_decisions.py](replay_decisions.py) verified the encrypted private decision batches locally against their archive digests, public scheduler key, UID, version, policy requests and API response hashes. Only the counts are published. Public readers can check the policy derivation and signed reports but cannot independently inspect the withheld bearer material.

## Report denominators

The in-window denominator is the number of distinct signed report revisions received by the pilot during the 180 s window. See the [binding logic](evidence.py) and [independent replay](verify_offline.py).

| Column in deployment.csv | Criterion |
| --- | --- |
| in_window_reports | All observed in-window revisions, with one verdict per revision |
| verifier_valid_reports | Valid verdict from the external verifier, before the E9 join |
| bound_signed | Signature passes and the applied generation, UID, policy, decision, cgroup and target match |
| accepted_reports | Both a valid verifier verdict and the E9 signature and binding checks |
| valid_outside_binding | Valid verifier verdicts outside that intersection |
| compliant_reports | Accepted reports whose verdict is also authorized and compliant |

Report coverage of active Pods uses at least one bound, signature-verified report for each eligible UID. A report revision and a distinct UID are different counting units. The all-phase cryptographic checks include preparation and follow-up. Watch receipts in the two streams can arrive in either order. The appraisal latency includes queueing and waiting for policy state as well as running the verifier.

## Source lineage

The first clean checkout of 767cafcfa found a line-ending mismatch between the acquisition workstation's CRLF copy of roster.csv and the LF blob already in Git. Its 49 lines differed only by carriage returns. The new package uses the Git blob digest for the file index and the coverage record. Recomputing the statistics produced identical trials.csv and stats.csv. No observation, exclusion or roster entry changed.

The [agent build](agent/build.sh) specifies the frozen baseline, six-hook extension, revision, instrumented cycle counter, test suite and OCI packaging. See [workload](workload/README.md) for the generator. The registered design remains in [README.md](README.md) and [roster.csv](roster.csv). The estimates use the same generator v2 across all included trials.

The sequence of operating changes is documented in [generator transport](AMENDMENT-1.md), [sandbox readiness](AMENDMENT-2.md), [clock collection](AMENDMENT-3.md), [workstation recovery](RECOVERY.md), [ledger space](AMENDMENT-4.md), [serial initial requests](AMENDMENT-5.md) and [waiting for initial verification](AMENDMENT-6.md). Each record links the affected attempts or gives their identifiers. The final pilot driver incorporates these changes. The measured update stream remains separate from the preparation phase.

The deployment code is specific to the four enrolled VMs and the campaign's exclusive reservation ledger. It is not part of offline reproduction. Do not execute it for replay.
