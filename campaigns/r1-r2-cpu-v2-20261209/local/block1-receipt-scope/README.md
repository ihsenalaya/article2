# Binding the direct-role pilot receipts to their applied cgroups

The verifier accepted four signed receipts for four distinct Pod UIDs. The decision ID, Pod UID, node and generation matched the applied policy snapshot for each Pod. All four signed cgroup IDs belonged to the corresponding applied set. Three identified the measured container's leaf cgroup. For mixed-a-2, the applied set contained 10720 and 10878, the signed receipt named 10720 and the measured container used 10878. All four receipts recorded a violation and returned authorized_and_compliant=false. The fixture intentionally attempted restricted operations.

The agent image recorded for this pilot came from commit b123e68480289f555620349baa0ef6b84db7bafe. In emitEvidence the agent aggregates counters across info.cgroupIDs and signs firstOrZero(info.cgroupIDs) in its cgroup ID field. This accounts for a valid receipt naming another member of the applied set. The receipts support conclusions about the Pod and policy. Attribution of individual operations uses the separate Pod probe output, marker files, file reads and TCP listener journals. Each row links to the original evidence journal by its one-based line number. The applied-policy snapshot uses the Pod name followed by -applied-policy.json.

The regenerated table uses the [original pilot journals](../../azure/qualification-20261209/mixed-roles-20261210T0740Z/qualification/runtimeguard/). The four observations all belong to that pilot. Formal repetitions contributed by this analysis are zero.

The first workstation check found different local probe and verifier executables. The [build procedure](../../protocol/freeze-candidate.md) reproduced the two SHA-256 digests in the archived pilot. The next check reproduced every archived verifier verdict at its original appraisal time before joining the receipts.

To regenerate from this directory after installing those two matching binaries, run the commands below.

```sh
work=$(mktemp -d)
python3 verify.py --out "$work/scope.csv"
cmp "$work/scope.csv" receipt-scope.csv
```
