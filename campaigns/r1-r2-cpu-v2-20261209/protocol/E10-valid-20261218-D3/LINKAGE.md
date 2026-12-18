# D3 valid-session linkage

Run from the D3 protocol directory with Python 3.11 or later. The reader uses only the standard library. The test suite creates temporary synthetic archives below this directory and reads the two pinned public Q8 files. It does not use keys or access a service.

```sh
python3 -B test_d3_linkage.py
q8=../../experiments/HCPU/E10-live-20261218-D1/q8
python3 -B d3_linkage.py "$archive" "$d3" --count 10 --exclude-q8 "$q8" > "$new_linkage"
```

Here `archive` points to the retired private cycles, `d3` to the public D3 directory and `new_linkage` to a new staging file. Only a successful exit produces a usable linkage record. Retain the checked record as `linkage.json` in the matching public snapshot. A partial snapshot requires its exact cycle count in both commands. The reader never writes into an archive.

```sh
python3 -B d3_linkage.py --public-only "$d3" --count 10 --exclude-q8 "$q8"
```

The D3 freeze must bind the bytes of `d3-schedule.json`, the worker boot, the issuing authority and the published D1 design. Each physical `D3-F-valid-NN` maps to the design coordinate `D1-F-valid-NN` and records its predecessor label `D1-Q8-valid-NN`. The latter is a schedule reference and implies no previous observation. Each public `valid-NN` directory is a cumulative export from the D1 cost renderer. The reader requires every prefix through the requested count and checks its checksum table, source commitments, coordinates, lot order, document positions, receipt fields and inventory. To guard against cross-cohort substitution, supply `--exclude-q8` in both modes. This option compares the eight published Q8 session identities and commitments using the pinned Q8 linkage and manifest. It cannot cover identities that were never published.

Private replay additionally checks reservation files, observations, policy activation, enrollment, report sequences, terminal revocation, two retirement readings and nonce uniqueness. It reconstructs the receipt chain and per-cycle commitment from the physical context, ready record and batches. Public replay checks commitments, identities and declared continuity against published records. It cannot independently verify raw signatures, physical device assignment, unredacted input identities or private map contents. Use the archived verifier and D1 cost renderer for cryptographic and document-level replay.
