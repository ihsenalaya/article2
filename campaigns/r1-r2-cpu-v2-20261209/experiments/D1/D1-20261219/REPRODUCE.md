# Reproducing the D1 functional comparison

The analysis uses public files only. It has no cloud dependency. The collection supervisor is separate. Running the supervisor would change the cluster and is unnecessary for verification.

## Offline replay

Use the published Git revision and a checkout that preserves the recorded bytes, including LF line endings. On Windows enable long paths and set `core.autocrlf=false` before checkout. The reference environment is CPython 3.12.14 with cryptography 51.0.1 and ReportLab 4.4.9, using the Vera fonts supplied by ReportLab. The commands below use a POSIX shell in this directory and an unused output path.

```sh
python -B integrity.py
python -B replay.py ../offline
python -B integrity.py ../offline
```

The first integrity check covers every indexed artifact. The manifest excludes itself, bytecode caches and the Git checkpoint markers. The second verification also compares the entire regenerated `results` directory byte for byte, including both vector graphics. The replay never reads the private archive. Ed25519 verification applies to agent reports. The issuance check uses public hashes, per-Pod references and decision receipts. The original signed placement material remains private.

For the independent archive reconciliation and unit tests, include all 148 files from [the input inventory](archive/inputs.csv) at their repository-relative paths. In a full Git checkout with the baseline objects available, the archive reader can instead use commit `58580e00f2810fcf4a3657b6cdac1ab322d883c4` directly.

```sh
export D1_INPUT_CHECKOUT="$(git rev-parse --show-toplevel)"
python -B archive_review.py --checkout "$D1_INPUT_CHECKOUT"
python -B -m unittest -q
```

## Source and publication receipts

Each admission and attempt records SHA-256 digests of the Python files in the collection directory at that point. The `revision` field identifies the last confirmed publication. The [source inventory](source-audit.csv) identifies the commit containing each observed version, including any offline helpers or supplementary stream reader prepared between checkpoints. The [publication receipts](publication.csv) end before preparation of the final manifest. A commit cannot contain its own Git confirmation. The [checkpoint records](checkpoints) give the preceding SHA and number of closed study pairs.

The following supplementary check requires the Git history containing those checkpoints. It is separate from the direct measurement replay.

```sh
python -B source_audit.py ../independent-sources.csv
cmp source-audit.csv ../independent-sources.csv
```

## How to trace one cell

1. Choose a tool, placement and repetition in [roster.csv](roster.csv). Find the corresponding row of [pairs.csv](results/pairs.csv). The ID identifies a folder under `sessions/<session>/attempts`. [attempts.csv](results/attempts.csv) includes calibration, any technical holds and completion receipts.
2. Join each Pod UID to [states.csv](results/states.csv). In each side's compressed JSON, compare creation, running and final Pod identities with the populated worker cgroup and the command receipt. Decode the Base64 bytes of the read and check the recorded SHA-256 digest. The output must match the immutable fixture byte for byte.
3. Check both retirement records. The two states of a repetition share a name and a namespace. A local cgroup number is scoped to its worker boot. Recorded monotonic values on different hosts are never subtracted.
4. Replay the first structurally complete policy snapshot at or after 40 seconds. An unfavorable verdict remains eligible. RuntimeGuard policy status, signature checks and the observed cgroup are retained separately in [runtimeguard.csv](results/runtimeguard.csv). For Tetragon, compare the policy UID with the installed policy and the worker status on either side of the read. The exporter can include earlier events from the same batch. The event check uses the current Pod UID and container ID.
5. The [clock table](results/clocks.csv) records the bounds at each selected exchange, with one row per worker per burst. [reservations.csv](results/reservations.csv) checks the resource roster and the four deallocation receipts against the power journal. These are provenance checks. They do not measure startup latency.

[tetragon_events.csv](results/tetragon_events.csv) indexes the original query results by snapshot and zero-based position. The process key is SHA-256 of the UTF-8 execution ID. The [supplementary comparison](results/stream_checks.csv) counts matching rows per Pod across the original query and the separate follow stream. It checks full record digests with multiplicity. [Acquisition notes](ACQUISITION.md) describe the procedure and the planned timeout.

Empty CSV cells in tool-specific columns mean that the quantity does not apply. Zero is an observed count. The two calibrations have their own [pair](results/pilots.csv) and [state](results/pilot_states.csv) tables. Historical records and calibration rows are excluded from all 40 study slots.
