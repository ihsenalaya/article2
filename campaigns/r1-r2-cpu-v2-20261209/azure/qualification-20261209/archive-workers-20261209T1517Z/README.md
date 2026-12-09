# Archived worker kernel qualification

The two dedicated workers were selected for an archival-kernel boot. The control plane was assigned the booted image kernel for this qualification. The attempt reused the established four-VM topology, the original private scheduler signing key and the previously deployed RuntimeGuard images. The worker-only procedure checked Kubernetes API readiness after each worker restart and compared the control-plane boot ID across the two restarts.

The expected worker kernel was `6.8.0-1064-azure` and the expected control-plane kernel was `6.8.0-1074-azure`. The direct test used the same 34-byte fixture and the same Pod before and after the signed restriction. It verified the current policy generation and the Pod UID and cgroup binding. The post-policy checks required `EPERM` from the direct probe and zero bytes from the separate read.

All three nodes initially became ready on `6.8.0-1074-azure`. The two workers subsequently booted `6.8.0-1064-azure` with Ubuntu package version `6.8.0-1064.72~22.04.1` and active BPF-LSM. Kubernetes reported all three nodes ready after the change. The two snapshots confirmed new worker boot IDs and the same control-plane boot ID. The API readiness check returned `ok` after each worker restart. GRUB selected the archived kernel for one boot. [Node transition](node-transition.json), [initial nodes](qualification/qualification-before-archive-nodes.json), [ready nodes after restart](qualification/qualification-nodes.json).

Both workers attached `lsm_exec`, `lsm_file_open` and `lsm_connect`. Both Pods read the 34-byte control before applying the signed policy and returned `EPERM` with zero bytes afterwards. The two policy records reported verified real enforcement for the expected Pod UID, node, generation and cgroup. [Worker A read](qualification/file-fixture-1-independent-read.json), [worker B read](qualification/file-fixture-2-independent-read.json), [independent replay](independent-replay.json).

Both fixture Pods were deleted. The session journal and an independent Azure VM inventory confirmed that all four VMs were deallocated at the end of the run. [Session status](session.json), [deallocation journal](deallocation.jsonl), [independent Azure inventory](final-power-state.json).

This run establishes the archived worker kernel as a candidate for the common pilot, with the control plane fixed at the image kernel. Repeat the explicit one-boot selection and verify both worker versions after any subsequent allocation. Tetragon equivalence and the remaining common pilot controls still need verification on the selected environment. The run contributed zero formal repetitions.

Replay the recorded observations from the repository root.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
python3 "$camp/azure/verify_qualification.py" \
  --record "$camp/azure/qualification-20261209/archive-workers-20261209T1517Z" \
  --out /tmp/runtimeguard-1064-worker-qualification.json
```
