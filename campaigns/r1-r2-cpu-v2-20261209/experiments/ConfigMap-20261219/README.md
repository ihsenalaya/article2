# Decision ledger checks for D1 and E4-ID

The original [D1](../D1/D1-20261219/REPORT.md) and [E4-ID](../E4/E4-ID-20261219/REPORT.md) results remain unchanged. This directory contains operational checks and an offline reproduction of the incident. It contributes zero new observations to either study.

## What the public records establish

The [snapshot audit](historical.py) reads each retained first and second state once. It requires the API size-limit message for the named ledger to classify a storage failure. The controller label alone cannot identify its cause.

| Original RuntimeGuard study | Policy snapshots | ReplayDetected labels | Explicit size-limit messages |
| --- | ---: | ---: | ---: |
| D1 | 40 | 40 | 40 |
| E4-ID | 160 | 54 | 54 |

[Calibration replay](review_pilots.py) evaluates three archived pairs. Both cross-worker pairs would stop the functional series under the new checks. The E4-ID restart pilot would pass. The latter illustrates why successful calibration alone does not establish that the ledger has space for the full batch.

## Maintenance on 19 December 2026

A private, verified backup preceded retirement of 2,575 closed test entries matched to expired signed records. The remaining 657 entries were unchanged on two reads. The ledger occupied 1,048,488 bytes before maintenance and 228,645 bytes afterwards. The record limit is expressed in bytes, independent of the number of entries. No private ledger, credentials or per-entry inventory is included here. The pilot and control plane were the only VMs started. The Azure instance views of all four CPU roles showed deallocation at 10:57:45 UTC.

## Checks for an independent collection

The [read-only check](capacity.py) budgets 1,024 bytes per additional lab decision plus 65,536 bytes of headroom. These are engineering allowances for the fixed test identifiers. They do not reserve storage or guarantee a successful write. The full D1 roster needs 42 new decision IDs including calibration. The full E4-ID roster needs 126. For all 168 IDs together the check requires 237,568 bytes free. The before and after snapshots had 88 and 819,931 bytes free respectively.

[Preparation](prepare.py) builds fresh collector directories without copying sessions or results. The collectors check capacity after inventory and before each RuntimeGuard batch, retain the first observed state and record storage diagnostics separately. D1 requires both active policies, identity changes, signed linkage and permitted reads in calibration. E4-ID requires a successful calibration for each condition. A failed calibration cannot be converted into a descriptive follow-up by this collector. Adverse study observations stay in the data. A signed report naming a particular container is still a separate endpoint.

## Offline reproduction

Use a complete checkout at this revision and Python 3.12 with the dependencies of the two historical collectors. From this directory run the following commands. The last two commands require unused destinations.

```sh
python -B -m unittest -v test_capacity
python -B historical.py
python -B review_pilots.py
python -B prepare.py D1 ../Maintenance/D1
python -B prepare.py E4 ../Maintenance/E4
```

These commands do not connect to Azure or Kubernetes. A new measurement needs its own roster, isolated output and publication receipts. Maintenance does not retroactively activate any observed policy or establish protection at startup.
