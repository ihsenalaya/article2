# Reproduce the functional follow-up

Use a complete checkout of the published revision, including the original D1 and E4-ID directories beside this directory. Keep file bytes unchanged, including LF endings. The reference environment used CPython 3.12.14, cryptography 51.0.1, ReportLab 4.4.9 with its packaged Vera fonts and Pillow 12.3.0. Run the following in this directory. These commands do not connect to a cluster.

```sh
python -B historical.py
python -B verify_followup.py
```

The first command recounts the size errors in every original RuntimeGuard group. The second checks the manifests, reviews the interrupted calibration separately and replays both studies into fresh temporary directories. It compares all result files byte for byte, runs a second count directly on the snapshots and regenerates [the cohort comparison](summary.csv) and [capacity receipts](capacity_audit.csv). The optional `--experiments` argument points to an alternative copy of the original experiments directory. PDF byte equality can depend on the exact build of the compression library and fonts.

## Inspect individual observations

1. Use [D1 pairs](D1/results/pairs.csv) or [E4-ID pairs](E4/results/pairs.csv) to obtain the attempt and subject name. Repetition numbers restart within each group. Join a pair to its first and second rows by attempt and subject. Filter state tables to `phase == study`. The E4-ID state table also contains calibration observations.
2. Find the attempt under `D1/sessions/<session>/attempts` or `E4/sessions/<session>/attempts`. Review the plan, first and second compressed snapshots, chronological polls, ledger diagnostics, paired outcomes and cleanup receipt. Each raw snapshot includes the join between Pod, container, measured cgroup, policy and report. D1 also contains the allowed marker read.
3. For each study, `replay.py` checks the roster and outcomes, including the signed worker reports against pinned public keys, and regenerates clock receipts, CSV files and vector figures. `independent.py` separately counts observations and compares the totals with the published CSV files. Its count of signature fields alone does not establish signature validity.
4. See [the interrupted calibration](D1/interrupted/README.md) for the disk incident. It is checked against its own snapshots and never credited as a study pair.

For retained output, replace the example paths with unused directories.

```sh
python -B D1/replay.py /tmp/d1-follow-up
python -B D1/integrity.py /tmp/d1-follow-up
python -B E4/replay.py /tmp/e4-follow-up
python -B E4/integrity.py /tmp/e4-follow-up
python -B independent.py --study D1
python -B independent.py --study E4
python -B reconcile.py /tmp/ledger-comparison
```

## Data boundary

The public record contains the observations used in the tables, the signed worker reports and digests of the placement evidence. The decision ledger backup, private placement archives and keys remain outside Git. Only their custodian can repeat the additional scheduler signature check with [issuance.py](issuance.py). It verifies signed records offline against the pinned scheduler key and emits aggregate counts. No private record is submitted to the cluster during replay.
