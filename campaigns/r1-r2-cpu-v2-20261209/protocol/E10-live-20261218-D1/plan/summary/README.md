# D1 public receipt summary

Run with Python 3.11 or later. This standalone reader uses only the standard library, the pinned parent `frozen.json` and explicitly named public receipt exports. It does not import the controller or read private archives. All output goes to a new directory outside the inputs.

From the protocol's `plan/` directory, set `rr` to the directory containing the public exports and `out` to a new directory. The command below illustrates an early prefix. For later inventories, pass the latest cumulative positive and paired views alongside the pilot. Earlier prefixes can also be supplied to verify continuity. File names do not determine their phases.

```sh
python3 -B summary/test_report.py
python3 -B summary/report.py --out "$out" "$rr/valid-01" "$rr/pilot" "$rr/main-prefix-01"
python3 -B summary/report.py --verify --out "$out" "$rr/valid-01" "$rr/pilot" "$rr/main-prefix-01"
```

The script verifies the input checksums, canonical JSON, exact slot order, ten-document batch structure, timing arithmetic, decision fields and summary statistics. A supplied prefix must match all its corresponding rows and commitments in each longer view. Duplicate snapshots, split pairs and divergent histories stop aggregation. Each phase contributes only its longest consistent view. Source commitments are SHA-256 digests of the original checksum tables.

The output includes per-pair guarded and control times in nanoseconds, endpoint and lot tables, separate positive-session counts, Markdown captions, vector figures and checksums. The tables separate per-document classification from per-batch release, completion, decryption and consumption. Pilot pairs never enter the main estimates. A complete main matrix has 300 document pairs, 30 batch pairs and 600 classifications. Partial observations remain descriptive. The interval figure is produced only from all ten complete lots. Whole-lot resampling retains the three repeats and all matched positions. For each endpoint, the relative half-width uses the observed control mean as its denominator.

A complete cost matrix covers a specific contrast. It cannot certify GPU binding, assign effects to a single subsystem, verify private signatures or establish coverage of the other functional families. The exported timings contain no absolute uncertainty bound. The replay makes no claim about hardware qualification.

The tests use disposable synthetic fixtures and a known ten-lot bootstrap example. Their output never enters the public inventory.
