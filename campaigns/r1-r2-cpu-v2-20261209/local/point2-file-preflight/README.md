# Point 2 file-policy preflight on kind

The dedicated `runtimeguard-r1r2-orchestration` kind cluster ran the file fixture and signed-rule preparation shared with the Azure check. `cat` read the 34 expected bytes before policy creation. The signer matched the trust anchor installed when RuntimeGuard started. The derived rule contained the expected file restriction, and the agent reported `Verified` for the matching Pod UID, worker, policy generation and cgroup. The cluster was deleted after the check. [Replay result](replay.json) and [cleanup](kind-cleanup.log).

The agent reported `evidenceMode=simulated` on this kind worker. The preflight ended after the signed rule and cgroup binding were verified. Real kernel denial remains an Azure pilot result to obtain.

Run the preflight with the dedicated kind topology and previously built RuntimeGuard images described in the [kind orchestration report](../orchestration/README.md). Load the agent and operator images into the dedicated cluster and build `operator/bin/r1r2-lsm-probe`, `r1r2-gen-keypair` and `r1r2-mint-test-decision` from their corresponding operator commands. Run the preflight from the repository root with the dedicated kubeconfig.

```sh
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/check_kind_file_policy.py \
  --kubeconfig "$kind_kubeconfig" --out "$private_dir/point2-file-preflight"
```
