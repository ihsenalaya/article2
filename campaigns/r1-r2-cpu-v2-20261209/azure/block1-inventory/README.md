# Block 1 Azure startup inventory

A dedicated startup on 10 December 2026 recorded runtime identities and kernel map sizes in East US 2. Both D8s_v7 workers booted 6.8.0-1074-azure with cgroup v2 and the bpf LSM active. The attached exec, file-open and connect programs referenced an events ring buffer of 1,048,576 bytes on each worker. The three rule maps each had capacity for 65,536 entries. These are configured capacities. The measurements do not count policy rules applied to an individual workload.

The pilot VM read the Pod statuses through Kubernetes. The manager was ready with image ID sha256:b9b7e6cd250adec4ac5b5981ac441fe3c0f7b784e745b4eee86c8a82272b1a82, matching the earlier deployment's retry-workload-images.json. Both agent container statuses reported ready=false in the pilot VM snapshot. The independent worker observations recorded attached programs. The snapshots were asynchronous. A separate control-plane query captured the subsequent readiness state in control-plane-readiness.txt. The running image IDs and the Calico component observations are preserved in runtimeguard-pilot.json.

This session inspected the default boot environment. The previous mixed-role trial used worker kernel 6.8.0-1064-azure and a separate agent image. The formal configuration still requires its own observations after the experimental inputs have been selected. This inventory contributed zero formal repetitions. [Session records](20261210T2043Z/)

From the repository root, the following command checks the enabled default FHIR subscription, tags, names, VM sizes and initial deallocation of all four machines. It starts the campaign hosts, reads the guest inventory using Azure Run Command, and requests and verifies deallocation in its cleanup. Keep the output directory private until any diagnostic files have been inspected.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
work=$(mktemp -d)
python3 "$camp/azure/block1-inventory/capture.py" "$work/record"
```

The cost snapshot is the daily group total returned by Azure Cost Management at query time and may change as charges settle. Azure supplied no cost breakdown for this individual session.
