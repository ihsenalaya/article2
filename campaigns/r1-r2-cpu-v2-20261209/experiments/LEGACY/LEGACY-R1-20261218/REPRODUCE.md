# Reviewing the LEGACY data

## Data acquisition and scope

The historical comparison comes from the immutable [submission](https://github.com/ihsenalaya/article2/tree/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/scale). The controlled rerun uses the [QCPU software](https://github.com/ihsenalaya/article2/tree/1da5ef67c206fa003764fdded601aa2b0839d746) with the exact [image identifiers](images.json). The VM probe, Kubernetes API driver and collection controller have separate clocks. Only the private pilot and worker supply time operands. See [timing](TIMING.md), [activation](PILOT.md), [CPU profile](PROFILE.md), [worker](WORKER.md), [report checks](LEGACY_VERIFY.md) and [coverage](OVERLAP.md).

The controller used Python 3.12.14, Paramiko 3.5.1 and cryptography 51.0.1. The Windows supervisor [power.py](power.py) reserves the existing lab, starts only the three required VMs, launches [run.py](run.py), restores the previous configuration and records deallocation. The live acquisition commands were `python -Bu power.py check`, `python -Bu power.py solo 10800` for the first two sessions and `python -Bu power.py solo 5400` for the third session in the operator's prepared lab. The duration argument sets an upper bound in seconds per reservation. Review and approval of the four-Pod calibration are required for each live segment. Private enrollment, transport material and encrypted decisions stay with the custodian. Replaying the published results requires neither Azure nor these private files.

## Reproduction from a fresh clone

Use Git with repository read access and Python 3.12 with cryptography 51.0.1. Replace the revision variable with the publication SHA from the handoff. The reference download reads the committed historical E1/E4 sources and the B1 records used by the profile test. It uses a temporary checkout outside the review tree. After the reference download all analysis is offline. Execute from a directory without an existing review clone or replay folder.

```sh
git -c core.autocrlf=false -c core.longpaths=true clone --filter=blob:none --single-branch --no-checkout --branch codex/legacy-20261218 https://github.com/ihsenalaya/article2.git legacy-review
cd legacy-review
git sparse-checkout set --no-cone /campaigns/r1-r2-cpu-v2-20261209/experiments/LEGACY/LEGACY-R1-20261218/
git -c core.autocrlf=false -c core.longpaths=true checkout --detach "$REVISION"
cd campaigns/r1-r2-cpu-v2-20261209/experiments/LEGACY/LEGACY-R1-20261218
python -B prefetch_history.py
python -B history.py
python -B history_checks.py -q
python -B -m unittest discover -s . -q
python -B integrity.py
python -B bundle.py ../legacy-replay
python -B integrity.py ../legacy-replay
```

The index excludes itself and timestamped publication markers. [integrity.py](integrity.py) hashes the listed files and compares the entire regenerated results tree byte for byte. [bundle.py](bundle.py) verifies the archive manifest and member hashes before replay. A passing comparison establishes computational reproducibility of the recorded observations. Independent hardware replication would require a new allocation and fresh deployments.

## Additional E1 control

After the 25-position study, the separately requested follow-up used the same supervisor and controller with LEGACY_PUB set to the followup subdirectory and `python -Bu power.py solo 3600`. The [registered plan](FOLLOWUP.md) specifies one additional E1 deployment after a separate calibration. The offline commands above also replay both extra archives and regenerate results/followup through [followup_e1.py](followup_e1.py). The original results/closure.json and figure cover the 25 primary trials only. Use [the additional closure](results/followup/closure.json) and [the six rows](results/followup/all_at_50.csv) for the supplementary analysis.

## Reading the files

- Each session has an admission probe, preflight, baseline, setup, progress, power and restoration records. Each deployment directory carries its namespace, slot, attempt ID, release confirmation, a compressed archive and a SHA-256 manifest. The pilot journal preserves requests, listing times, watch events, decisions by digest, submitted identities, the freeze and external receipts. Worker records preserve process snapshots, CRI and per-CPU BPF reads. Only E4 has a separate hold log. Signed objects are retained with their signatures. A byte-level hash of each stored JSON object and the canonical signed-payload digest serve different purposes.
- A capture result precedes the independent checks. The formal roster uses only unique closed non-pilot receipts, cross-checked against the archives, private-issuer attestations, restored profiles and monitored slots. Private verification via [replay_decisions.py](replay_decisions.py) includes the encrypted batches. Public reviewers can audit response and UID correspondence and verify the reports themselves. They cannot decrypt the original scheduler requests.
- In the results, attempts.csv lists each observation, reservations.csv the powered intervals and profiles/ the CPU checks. timestamps.csv gives the original pilot monotonic timestamps in ns for the historical polling endpoint and separate API watch times. A watch receipt is an observation of a state transition. The two measurements can have different latencies.
- The [statistics guide](STATS.md) defines the primary CSVs and intervals. policy_history.csv describes state transitions, refusal diagnostics and verifier checks by Pod. Empty fields denote inapplicable or unobserved values. Check the stage, outcome and refusal columns before interpreting a blank delay. An unresolved activation at its deadline remains a censored failure. Report revisions, Pod UIDs and deployments are separate denominators.
- [corroborate.py](corroborate.py) decodes the per-CPU counters, checks process identities and appraises signed evidence independently. corroboration.csv and signed_snapshot.csv retain the pilot flag. The latter uses the final list, one row per signed object. recorded_events sums only behavior counts explicitly present. fields_present counts those populated fields. Blank drop readings mean omitted fields. The authoritative loss measure is the difference of two direct node counters bracketing the interval. This measure covers all node activity, including observation overhead.
- The supervisor preserves the original controller ledger outside the public archive when retiring matched expired test entries. ledger-size.jsonl records their digests, the removed namespaces and verification of other entries. No active decision is eligible. See [retire.py](retire.py).
