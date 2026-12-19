# Offline replay

The files come from [the Series C freeze](https://github.com/ihsenalaya/article2/tree/1e3202b351daf5377fd03a89dc07ac765322ab26/campaigns/r1-r2-cpu-v2-20261209/experiments/B1/B1-R2-20261218-C). The [inventory](results/inputs.csv) records the path, size and SHA-256 digest of every input. Both the B1 records and the older supporting observations are present at the same paths in this release. Use LF-preserving checkouts. On Windows set Git core.autocrlf to false and enable long paths before checkout.

The tabular replay uses the Python standard library. The vector figure uses ReportLab 4.4.9 and its bundled Vera fonts. Reference environment CPython 3.12.14. No cloud services, cluster access, workload binaries or private data are required. The review reads selected archived files and checks their digests against the corresponding per-attempt manifests and ledger seals. It does not repeat the external signature appraisal.

From this directory in a Git checkout, use an unused directory for any new outputs. The following commands use a POSIX shell.

```sh
export B1_INPUT_CHECKOUT="$(git rev-parse --show-toplevel)"
python -B replay.py --checkout "$B1_INPUT_CHECKOUT"
python -B -m unittest -q
python -B figure.py
sha256sum -c SHA256SUMS
```

With a full Git history the replay can also read the original Git blobs directly using `python -B replay.py`. Add `--write ../independent` to recreate the eleven data files in a new directory. Without that option the reader checks every regenerated CSV and JSON file against the release. The figure check separately regenerates the PDF and SVG in memory and compares the bytes. The release manifest excludes itself.

The reference rate grid is a retrospective mapping only. The output files preserve original position IDs, excluded rows and missing node counters. Calibration and mixed positions cannot silently become rate repetitions. The tests reject duplicated cells, mismatched identities, missing trace rows, changed bytes and double credit for an attempt.
