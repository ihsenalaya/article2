# D1 workload attribution · Registered 19 December 2026

This separate functional repeat follows the [D1 report audit](../../../review/D1/D1-ATTRIBUTION-20261219/README.md). Historical results stay unchanged. The earlier series matched 23 of 40 workload cgroups directly. The deployed QCPU build is pinned by [its recorded binary](../../../qcpu/local/binaries.sha256) and [build recipe](../../../qcpu/build.sh). Its source predates the later pinned-leaf option. In the baseline at 1da5ef67c206fa003764fdded601aa2b0839d746 the aggregate counter snapshot and first signed ID are in ebpf-agent/cmd/agent/main.go at lines 1028 and 1077.

## Single change

The [opt-in patch](agent/workload-evidence.patch) resolves the current sole regular container from the running Pod UID, node and full containerd ID. It requires a unique populated leaf in the tracked set and projects a copy of the report scope onto that leaf for both the cgroup ID and the behavior counters. Ambiguous identity prevents emission in this mode. The full policy application list, original default, evidence schema and enforcement logic are unchanged. This study covers single-container Pods only. The reported cgroup is determined independently of the unprivileged observer that evaluates the outcome.

The baseline executable was reproduced byte for byte with Go 1.27.5. The [build script](agent/build.sh) checks both binaries and the OCI identity. The [offline package](oci.json) is imported on each worker. The manager image is unchanged and its expected agent digest follows the worker image for this reservation. Template changes are conditional on the original identity and resource version. Restoration checks the original hashes, worker images and ready controller. A cached inactive OCI image may remain after the experiment.

## Enrollment and checks

Use an exclusive reservation on the same four CPU VMs. The original [registered functional D1 protocol](../../ConfigMap-20261219/PLAN.md) and 20-pair roster apply. Before enrollment verify clock qualification, available ledger space and live agent image and flag. One separate cross-worker pilot must meet all prior gates and both signed IDs must match their observed leaves. Freeze the version for all study observations. Retain the first eligible snapshot at the existing settling interval, before the permitted read. Keep other-ID outcomes. Only an incomplete technical acquisition may be repeated with a separate receipt.

| Group | Pairs | States |
| --- | ---: | ---: |
| Replacement on A | 10 | 20 |
| Replacement from A to B | 10 | 20 |

The primary endpoint is exact equality between the signed cgroup ID and the populated cgroup independently observed for the workload, over all 40 states and both sides of each pair. The target is 40/40 and 20/20. Report policy activity, applied-list membership, signatures, policy linkage, identities and the authorized 34-byte marker reads separately. There is no Tetragon rerun or startup protection claim. Preserve all public observations, calibration and operational receipts. Exclude private evidence material from Git. Verify deallocation before releasing the CPU reservation.
