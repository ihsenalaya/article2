# Azure hardware and enforcement qualification

This qualification used the four prescribed VMs in `eastus2` under the FHIR subscription. Azure provisioned both D4s_v7 roles and both D8s_v7 workers. The guests reported an Intel Xeon 6973P-C, 8 vCPUs on each worker and cgroup v2. The Ubuntu Gen2 Jammy image `22.04.202612030` supported NVMe and initially booted `6.8.0-1074-azure`. The cluster used Kubernetes `v1.30.14`, containerd `2.2.1` and Calico `v3.28.2`.

## Attempts

| Record | Observed outcome |
|---|---|
| [Initial VM and cluster bootstrap](initial/) | Four VMs provisioned, three cluster nodes ready and RuntimeGuard rolled out on both workers. BPF-LSM was active on the workers. The hook listing failed at the local tool lookup. The next check established that Ubuntu's `bpftool` was reachable through its packaged link. All four VMs were deallocated. |
| [First archive-kernel restart attempt](archive-session/) | The Azure CLI returned an empty asynchronous start response. The driver rejected it as JSON and verified deallocation. No kernel result was recorded for this attempt. |
| [Archive-kernel boot](archive-session-02/) | Both workers and the control plane booted `6.8.0-1064-azure`, and both workers retained BPF-LSM. The API server refused the readiness request as the control plane recovered. Worker snapshots from this interval contained no attached RuntimeGuard LSM hooks. The attempt ended with all four VMs deallocated. |
| [Archive-kernel readiness retry](archive-session-03/) | Both workers again booted `6.8.0-1064-azure` with BPF-LSM active. The control plane did not return to SSH within the boot deadline on this attempt. The archived cluster did not reach a state suitable for the direct file check. |
| [Image boot and version drift](image-kernel-session/) | Kubernetes returned with both workers on `6.8.0-1077-azure` and the control plane on `6.8.0-1064-azure`. The `bpftool` records contain attached `lsm_exec`, `lsm_file_open` and `lsm_connect` programs on both workers. The planned `6.8.0-1074-azure` worker check stopped before the workload. |
| [Qualification on the selected worker kernel](worker-kernel-session/) | Kubernetes confirmed two `6.8.0-1077-azure` workers and a `6.8.0-1074-azure` control plane. Offline replay verified all six links. The positive file read returned zero bytes, so the signed restriction was never applied. |
| [Fixture restart attempt](file-policy-session/) | The corrected fixture did not run. The hook-readiness check timed out during agent startup. The agent logs also showed errors loading the trust anchor after the preceding check replaced the ConfigMap key. Azure verified deallocation and the teardown journal records the dedicated group's deletion. |
| [Fresh deployment gate](fresh-quota-rechecks.jsonl) | Terraform produced a create-only plan for the original four VMs. Both Azure quota interfaces continued to show 12 of 24 Dsv7 vCPUs in use after group deletion. Ten rechecks left 12 of the required 24 vCPUs available. The fresh plan was never applied. |
| [Explicit deployment and version comparison](deployment-submission-20261209T1445Z/) | Azure accepted the same four-VM plan. Kubernetes reported `6.8.0-1074-azure` on both workers and the control plane. Worker A completed the signed file-denial check. The Pod cleanup timeout interrupted the run before worker B, and Azure verified deallocation. |
| [Signed file-rule retry](deployment-submission-20261209T1445Z/file-policy-retry/) | Both workers on `6.8.0-1074-azure` read the 34-byte control fixture before the signed policy and returned `EPERM` with zero bytes afterwards. The direct observations are qualification evidence. |
| [Archived worker kernel qualification](archive-workers-20261209T1517Z/) | Both workers booted `6.8.0-1064-azure` with BPF-LSM active and attached the three RuntimeGuard LSM hooks. Both passed the signed file-rule check. The control plane retained the same boot on `6.8.0-1074-azure`. |
| [Tetragon direct file-rule qualification](tetragon-file-20261209T1557Z/) | Kubernetes 1.30.14 rejected the 1.8.0 policy CRDs. Tetragon 1.7.1 passed the direct file check on both `6.8.0-1064-azure` workers. Each returned `EPERM` and zero bytes with two Tetragon overrides. |
| [Direct execution and TCP qualification](direct-operations-20261209T1635Z/) | RuntimeGuard and Tetragon 1.7.1 reproduced the same direct exec and TCP decisions and independent effects on both `6.8.0-1064-azure` workers. Each condition preserved the permitted operations and returned `EPERM` on both restricted operations per worker. |
| [Same-name Pod recreation](recreation-20261209T1808Z/) | RuntimeGuard observed fresh UIDs and cgroups on same-worker and cross-worker recreation. The synthetic file was readable before each fresh signed decision and then denied. Tetragon 1.7.1's unchanged label-scoped rule denied the first measured read in both recreated Pods. |
| [Signed file permission transition](permission-transition-20261209T1830Z/) | A continuous single-Pod read stream confirmed allow, deny and restore across three signed decisions. An independent read confirmed each effect. The external verifier accepted the one collected signed revision, from the restored generation. |
| [Interrupted per-generation proof pilot](permission-transition-proofs-20261209T1849Z/) | The first permission allowed reads. Two receipts failed the payload-digest check and the sequence stopped before withdrawal. The agent correction passed local tests. |
| [Corrected agent proof and cgroup check](corrected-permission-transition-20261209T1914Z/) | Both first-generation proofs verified with the corrected image. The pilot stopped at its parent-cgroup check. The archived worker inventory identified the actual leaf cgroups for the retry. |
| [Corrected agent permission transition](corrected-permission-transition-20261209T1922Z/) | The image was verified on kind and both Azure workers. The file was read, denied and read again. The verifier accepted 3 of the three tracked policy generations. |
| [Ten-Pod reference load](reference-load-20261209T1945Z/) | The measured reference window sustained 90 operations/s. All 16,200 scheduled operations completed in the 180 s window. The independent TCP listener matched the client counts. |
| [Ten-Pod protected load](protected-load-20261209T2108Z/) | Tetragon and corrected RuntimeGuard each completed all 16,200 scheduled operations in 180 s. The RuntimeGuard verifier accepted 105 receipts. The first Tetragon event export supplied exec and connect records and zero file-open records. |
| [Tetragon projected-fixture retry](tetragon-load-retry-20261209T2127Z/) | The same workload sustained 90 operations/s. The export contained projected-file records on all ten Pods. The isolated one-read control produced 1,145 raw file records, including 367 distinct raw lines. The event accounting remains open. |
| [Reference load with four-node telemetry](reference-resources-20261210T0619Z/) | The ten Pods completed all 16,200 scheduled operations. Each Azure role supplied 182 samples and separately attributed component counters. |
| [Protected load with four-node telemetry](protected-resources-20261210T0637Z/) | Aligned resource pilot records were verified for tetragon and runtimeguard. The export and proof records preserve each observed measurement scope. |
| [Live verifier and export provenance](metered-verifier-20261210T0710Z/) | The live verifier used 341,359 µs of measured pilot cgroup CPU with 60 appraisals fully inside the measurement window. Tetragon had 27,118 additional occurrences of identical records within the indexed source files. |
| [Mixed direct permissions and concurrent roles](mixed-roles-20261210T0740Z/) | The independent direct-effect replay verified tetragon, runtimeguard for both roles on both workers. |

The readiness retry waits for the API and requires all three kubelets to report the expected archived kernel. The published worker A package history shows that the original `linux-tools-azure` metapackage pulled in `6.8.0-1077-azure` as a dependency. The bootstrap now installs the tools for the running ABI directly. The recorded image-boot mismatch and the subsequent check with `6.8.0-1077-azure` explicitly required on both workers are separate runs.

The direct file check uses a disposable fixture and the same Pod before and after the signed restriction. Its positive check requires the expected bytes. The corrected session keeps the original signing key in a restricted local file and checks that its public key matches the deployed trust anchor. The probe's kernel return and a separate read command are recorded on the restricted path.

## Verified outcome and remaining gate

The recorded `6.8.0-1077-azure` worker session supplies the attachment evidence for all three RuntimeGuard LSM hooks on both workers. The retained signer workflow was checked locally for rejection of a mismatched public key.

The FHIR inventory queries found zero visible Dsv7 VMs, scale sets, Compute fleets or capacity reservation groups in `eastus2`. Both [Compute usage](fresh-quota-rechecks.jsonl) and the [Quota REST endpoint](quota-service-read.json) reported 12 Dsv7 vCPUs in use. The underlying allocation responsible for this count remained unconfirmed. The [four VM deletions](azure-deletion-events.json) and the [absent resource group](final-state.json) were independently checked. The retry created zero resources. [Azure quota documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/quotas)

The follow-up reused the Azure fixture preparation on kind. The expected 34 bytes were independently read and the original signer produced the verified file policy in audit mode. At that time, Azure CLI checks and direct Compute and Quota REST reads still reported 12 vCPUs in use against a limit of 24. The regional quota showed 84 vCPUs available and the campaign group remained absent. [Kind preflight](../../local/point2-file-preflight/README.md), [follow-up quota journal](point2-quota-recheck.jsonl) and [raw REST responses](point2-quota-rest.json).

The operator then explicitly requested submission of the same four-VM plan despite the reported shortfall. Azure accepted the deployment. All four VMs reached `running` and the Dsv7 quota then reported 24 of 24 vCPUs used. The deployment initially booted `6.8.0-1074-azure`. The subsequent worker-only check reproduced the archived worker kernel and verified RuntimeGuard's direct file restriction. The comparator reproduced that direct denial on the same worker kernel. [Explicit deployment record and version comparison](deployment-submission-20261209T1445Z/README.md), [archived worker qualification](archive-workers-20261209T1517Z/README.md), [Tetragon check](tetragon-file-20261209T1557Z/README.md).

## Pilot boundaries

The [Tetragon candidate](tetragon-candidate/) rendered version 1.8.0 with NRI for Kubernetes 1.30.14. Both Azure workers reached the public registry endpoints and received HTTP 401 without registry credentials. The [archived worker kernel record](archive-session-03/archived-kernel-capabilities.json) shows `CONFIG_BPF_KPROBE_OVERRIDE=y` on both workers, a prerequisite of the documented kprobe return-override mechanism. Pre-effect comparator parity, full load-rate selection, timed permission transitions, cross-worker clock uncertainty and real event loss remain open. No formal run was started. [Tetragon enforcement](https://tetragon.io/docs/concepts/enforcement/), [Tetragon override action](https://tetragon.io/docs/concepts/tracing-policy/selectors/#override-action)

The initial clock snapshot captured one worker before its time service reported synchronization. It records wall time on each side of the SSH call and gives a point-in-time check of NTP state. It supplies no calibrated offset for the transition experiments.

## Accounts and artifacts

The REST subscription response identified the offer as Pay-As-You-Go. Its price-sheet query was unavailable. The [running-cost preflight](../preflight-20261209T132639Z/cost-scope.json) contains the public unit rates. The [supplemental public catalog](ancillary-retail.json) preserves storage transactions and public outbound transfer tiers. The first [billing query](billing-snapshot.json) received HTTP 429. The [follow-up](billing-follow-up.json) returned no settled charge for the group at capture.

The public records omit the SSH configuration, keys, Terraform state and binary plan, kubeconfig and live access material. The published Terraform activity retains completion times by resource type with resource IDs removed. Node records retain the Kubernetes node identity and effective versions with machine IDs and system UUIDs removed. See the [commands and prerequisites](../README.md) to reproduce the runs.

Replay the successful hook observations from the archived session.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
python3 "$camp/azure/verify_qualification.py" \
  --record "$camp/azure/qualification-20261209/worker-kernel-session" \
  --out /tmp/runtimeguard-azure-qualification-replay.json
```
