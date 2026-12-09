# Explicit Azure deployment submission

Terraform submitted the unchanged create-only East US 2 plan on FHIR at the operator's request. Azure created and reported all four VMs running. The plan contained 17 resource additions. The VM inventory matched two `Standard_D4s_v7` instances and two `Standard_D8s_v7` instances. [Plan](plan-summary.json), [apply output](terraform-apply.log), [running VM inventory](vms-running.json).

The Dsv7 quota showed 12 vCPUs used out of 24 before the submission and 24 used out of 24 after the four VMs were running. The actual deployment succeeded. The allocation request used the same subscription, region and VM sizes as the plan. [Quota before](quota-before.json), [quota after](quota-after.json).

## Environment compared with the Zenodo archive

The protocol uses the `v1.0.0` archive as its starting point. The archived CPU microbenchmark and the BPF-LSM, performance, scale, revocation, Pod recreation, control-plane tampering and observation-completeness environment records agree on `6.8.0-1064-azure`. The archived closure environment records Kubernetes `v1.30.14` and omits the kernel field. [Machine-readable comparison](environment-comparison.json).

| Component | Archived environment | This Azure qualification |
|---|---|---|
| OS | Ubuntu 22.04.5 LTS | Ubuntu 22.04.5 LTS |
| Linux kernel | `6.8.0-1064-azure` | `6.8.0-1074-azure` on both workers, the control plane and the pilot host |
| Kubernetes | `v1.30.14` | `v1.30.14` on all three Kubernetes nodes |
| Container runtime | containerd `2.2.1` | containerd `2.2.1` |
| Calico | `v3.28.2` | `v3.28.2` in the applied manifest and the running Pods |
| Worker VM for the CPU microbenchmark | `Standard_D2s_v7` | Two `Standard_D8s_v7` workers as specified for the revision |
| RuntimeGuard | CPU microbenchmark based on `330134e` with working-tree instrumentation | Revision qualification images, with OCI manifest digests recorded per host |

The first qualification verified the file-read control and denial on worker A. The independent read returned the expected 34 bytes before applying the signed policy and zero bytes with `EPERM` afterward. The harness waited 20 seconds for the Pod to terminate, while Kubernetes granted it 30 seconds. The API accepted deletion and the wait expired before the worker B fixture was created. Azure deallocated all four VMs. The original observation and the stop are both retained. [Positive read](bootstrap/file-fixture-1-positive-read.json), [probe result](bootstrap/file-fixture-1-after.json), [independent read](bootstrap/file-fixture-1-independent-read.json), [cleanup timeout](bootstrap/file-fixture-1-delete.json), [deallocation](deallocation.jsonl).

## Signed file-rule retry

The retry restarted the same scoped VM group and reused the original scheduler signing key. The Kubernetes inventory again showed `6.8.0-1074-azure` on both workers and the control plane. Both Pods independently read the expected 34 bytes before applying their signed rule. Each policy reached `Verified` with real enforcement, the current generation, the expected Pod UID and a cgroup binding. After application, the direct probe observed `EPERM` on each worker and a second read with `cat` returned zero bytes on each worker. The retry allowed 60 seconds for fixture deletion. [Effective container images](retry-workload-images.json), [retry records](file-policy-retry/qualification/), [replay](file-policy-retry/independent-replay.json).

Offline replay of the archived evidence is available from the repository root.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
python3 "$camp/azure/verify_qualification.py" \
  --record "$camp/azure/qualification-20261209/deployment-submission-20261209T1445Z/file-policy-retry" \
  --out /tmp/runtimeguard-1074-file-policy-replay.json
```

This was a qualification run on the image kernel with a benign synthetic file. The archived kernel, comparator parity, pilot rates, transition timing and event loss remain open for the common pilot. The run contributed zero formal repetitions.

Both fixture Pods were deleted. The session verified deallocation and a separate Azure CLI inventory confirmed all four VMs were deallocated. The dedicated group retains the disks and network resources for the remaining pilot. [Deallocation journal](file-policy-retry/deallocation.jsonl), [independent VM inventory](file-policy-retry/final-power-state.json).
