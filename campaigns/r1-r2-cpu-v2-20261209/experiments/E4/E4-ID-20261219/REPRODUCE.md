# Reproduce the functional results offline

Use a fresh checkout of the frozen Git commit with LF line endings and Git long paths enabled on Windows. The commands below run in `campaigns/r1-r2-cpu-v2-20261209/experiments/E4/E4-ID-20261219`. Keep the destination outside this directory. The reference environment is CPython 3.12.14, cryptography 51.0.1 and ReportLab 4.4.9 with its supplied Bitstream Vera fonts. The verification needs no Azure account, private credentials, active cluster, signing procedure or remote API.

```sh
python -B design.py
python -B -m unittest -q
python -B integrity.py
python -B replay.py ../offline
python -B integrity.py ../offline
```

1. The design check regenerates the 80-slot roster. The tests include the original public records for both workers in [QCPU run 02](../../../qcpu/cloud/records/run-02) and the [Legacy verifier and E4 pilot](../../LEGACY/LEGACY-R1-20261218). Keep these paths from the same commit when using sparse checkout. They serve as test fixtures only.
2. The manifest covers every experiment file except its own bytes, Python caches and the Git checkpoint markers. Each marker precedes its commit. The publication log lists the confirmed remote revisions up to preparation of the manifest. The final publication is identified by its Git commit.
3. The replay requires an absent destination. It recomputes public power receipts, clock summaries, signed report checks, observation pairs, counts and both vector figures. It rejects missing or duplicate study slots, incomplete source records and a disagreement with the counts archived at collection. It checks the signed reports against the public worker keys in [pins.json](pins.json). The placement issuer records contain digests and non-sensitive receipts. Full placement credentials and private keys remain outside Git. Public verification cannot independently reconstruct or sign those credentials.
4. The last command requires the reproduced file list and all result bytes to match. The [acquisition notes](ACQUISITION.md) cover unsuccessful attempts. The replay uses the four measured batches and explicitly verifies the failed calibration of the descriptive A to B group. Held attempts remain visible in the inventory.

## Reading an individual pair

Select a row in `results/pairs.csv` by `kind` and `rep`. Join its `attempt` to `id` in `results/attempts.csv` to recover the session. In `sessions/<session>/attempts/<attempt>/`, open `first.json.gz` and `second.json.gz` as gzip-compressed JSON. The keys of the object maps refer to Pod names. A replacement has a separate policy name. Match the Pod UID, node, container ID and the selected local cgroup entry to the corresponding rows in `results/states.csv`. Filter that table to `phase=study` to exclude pilot states. The surrounding `read-*` files retain the successive polling and retirement observations.

All cgroup readings use the named worker's monotonic clock and boot ID. The private pilot's QCPU exchanges are diagnostic. Interpret each `lower_ns` and `upper_ns` pair in `results/clocks.csv` as a worker-minus-pilot offset interval at that exchange. Do not compare raw monotonic values across boots or workers. No exposure time or cross-host latency is estimated.
