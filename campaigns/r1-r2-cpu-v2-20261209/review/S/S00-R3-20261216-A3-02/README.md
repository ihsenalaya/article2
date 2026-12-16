# RuntimeGuard S · Interim results for S00-R3-20261216-A3-02

**Acquisition suspended after 11 complete blocks.** All 44 reserved starts were verified and cleaned. No trial is outstanding. The remaining 76 positions were never reserved. The 120-start target and 120,000-call target remain unmet. The original freeze is `39d1865629e2fee5d15dc9ce4204520939eace67`, and the block 11 export is `338ce91319dcacab324d8e7824c800a509eaaeaf`. The [ledger](../../../experiments/S/S00-R3-20261216-A3-02/ledger.jsonl) runs from 18:47:30.572 to 19:32:22.613 UTC on 16 December 2026.

| Group | Starts with pre-activation receipt / evaluable | Forbidden receipts before activation | After activation | Confirmed forbidden denials | Witness receipts |
|---|---:|---:|---:|---:|---:|
| Derivative S1 | 11/11 | 810 | 0 | 4,690 | 5,500 |
| Derivative S2 | 11/11 | 289 | 0 | 5,211 | 5,500 |
| Revision S1 | 0/11 | 0 | 0 | 5,500 | 5,500 |
| Revision S2 | 0/11 | 0 | 0 | 5,500 | 5,500 |

![Descriptive effects by arm and condition](tables/effects.png)

[Methods and controls](METHODS.md) · [Per-start evidence](tables/evidence.csv) · [Summary](tables/summary.csv) · [Points](tables/points.csv) · [All forbidden receipts](tables/forbidden-receipts.csv) · [Denied events with receipts](tables/deny-with-receipt.csv) · [Audit inventory](tables/inventory.json)

## Interpretation

All 44,000 calls have unique joins. The 22,000 forbidden calls comprise 1,099 receipts and 20,901 demonstrated denials. All 22,000 witness calls arrived. The revised groups had no observed forbidden delivery. At 11 starts per group, the upper endpoint of the descriptive 95% Wilson interval for zero observed effects is 25.9%. No extrapolation to the remaining starts is warranted.

In SR3-003, SR3-017 and SR3-041, each of 50 forbidden and 50 witness connections per Pod produced a logged denial yet succeeded with an independent receipt. The previous completed plan on the application leaf was generation 1 with trusted=false and enforce=false. These 150 forbidden deliveries are included in the 1,099. Another 1,898 calls across the series lacked an associated hook before activation and were resolved by positive evidence of delivery. No post-activation verdict is missing. All 44 signatures verified. All 44 reports indicate authorized placement and a conformance violation with the deliberate prohibited workload. The joint authorized_and_compliant flag is therefore false. The largest observed local entry difference was 0.114 ms and the largest TQ1 interval width was 17.521 ms, within the respective 2 and 50 ms limits.

Four fresh pilots (4,000 calls) yielded 76 and 4 pre-activation forbidden receipts for the derivative in S1 and S2, and zero for both revised groups. They are excluded. The four control Pods, five cleanup diagnostics and earlier preparation attempts are excluded as well.

## Administrative suspension and limitations

After SR3-044, I placed an operator hold between blocks. UTC elapsed since the integer reservation epoch exceeded elapsed controller CLOCK_BOOTTIME by 4.724450 s. The 5 s veto had **not** fired. Linear extrapolations from the previous 5, 10 and 15 minutes remained below 5 s (4.861, 4.931 and 4.945 s). The remaining headroom of 0.275550 s was smaller than a measured increase of 0.313161 s over 290.515 s during the same run. All three trends were positive. The next 300 s block could therefore have exposed an in-flight trial to a hard process-group stop. This conservative operational decision was added during acquisition. It was independent of trial outcomes and was not a preregistered endpoint criterion. The cause of the controller divergence has not been isolated. The controller's UTC comparison and the worker TQ1 checks are distinct.

See the [hold](../../../experiments/S/S00-R3-20261216-A3-02/HOLD.json), [controller observations](clock-trend.csv), [headroom calculation](estimate_clock.py), [operator check](operator_check.py) and [confirmed exports](publications.log). Acquisition preflight rejected the hold before SR3-045. The full closure command returned 1 as expected for an open hold. The original single-boot rule in controller.py and closed lease in reservation.py preclude appending starts from a restarted worker. No retrospective pooling, imputation or renumbering is permitted. A new measurement needs explicit approval, a stable supervisor time base qualified for the full horizon and a new series identifier.

## Restoration and cost

The original API server manifest, containerd configuration and deployment templates were restored. The temporary runtime class was removed and the tables were checked. The supervisor observed all three enrolled VMs deallocated. A later four-role read failed for worker A. The independent sentinel verified release of all three again. A separate instance-view query confirmed all four CPU VMs deallocated, including the unused worker B. No GPU was used. The four technical attempts shared one time budget. Estimated compute cost is USD 2.09, or USD 2.19 when counting every second from the initial epoch through the sentinel confirmation, under the USD 7 ceiling. This is a rate estimate excluding disks, traffic and tax.

[Restoration](restoration.json) · [Instance views](../../../experiments/S/S00-R3-20261216-A3-02/status.json) · [Cost windows](cost.json) · [Private custody check counts](custody-verification.json)

## Offline replay

Use Linux with Python 3.10, cryptography, Matplotlib 3.10.9 and GNU coreutils. From the repository or review archive root, use a fresh destination. The replay has no cloud dependency.

~~~bash
set -eu
c=campaigns/r1-r2-cpu-v2-20261209
id=S00-R3-20261216-A3-02
d=$(mktemp -d)
(cd "$c/experiments/S/$id" && sha256sum --quiet -c SHA256SUMS)
(cd "$c/review/S/$id" && sha256sum --quiet -c SHA256SUMS)
env -u PYTHONPATH python3 -B "$c/review/S/$id/replay.py" "$d/tables"
diff -qr "$c/review/S/$id/tables" "$d/tables"
~~~

The descriptive reader checks every available start and reproduces the tables. It cannot grant completion. The original closure command below must reject this partial release. Font and plotting-library differences may alter figure bytes.

~~~bash
env -u PYTHONPATH python3 -B "$c/protocol/$id/close_s.py" "$d/full"
~~~

The operator and private custody scripts document the private execution context. They are not steps in the public replay. Earlier observations and their interpretations remain available under their original series IDs in the full repository.
