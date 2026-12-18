# A3 · Device opening under RuntimeGuard on a confidential H100

On 18 December 2026, two fresh single-container Pods ran a static device probe on one Azure Standard_NCC40ads_H100_v5 node under K3s. Both used the same visible H100 NVL, boot, driver 595.91.07, kernel 7.0.0-1019-azure-fde, frozen image and corrected agent. NVIDIA reported CC ON and ready. SSH forwarding carried the mutually authenticated relay traffic to a verifier outside the VM. The scope was commissioning. No inference, model admission or key delivery was performed.

| Control | Application cgroup | Host PID and TID | Generation | Start, event, end in worker monotonic ns | LSM decision | Open | Verified T after open |
|---|---:|---:|---:|---|---|---|---|
| grant-66659e | 13272 | 7189 | 2 | 282217403159, 282217428560, 282217472761 | allow | fd 4, errno 0 | valid, compliant, one allowed open |
| withhold-46f81c | 14430 | 9068 | 2 | 370044082337, 370044106637, 370044139138 | deny | fd −1, EPERM | valid, noncompliant, one denied open |

Each open targeted /dev/nvidia0 with major 195 and minor 0. Both arms retained permission on /dev/nvidiactl. A separate authority authorized the **attempt** in each arm. The runtime policy determined the outcome. The workload observed the return value. The matching LSM event and T counters corroborate attribution. The trace cannot establish the fate of an existing descriptor or a running CUDA computation.

## Evidence and limits

* The active Pod, UID, container, host process, cgroup, GPU, boot, image and policy were checked before the operation. Observations from the Kubernetes API, CRI, kubelet resource API, allocation checkpoint, NVIDIA driver and process namespace agreed. The direct application observations and relevant BPF snapshots were identical on either side of the open. The operator derived P from the externally signed D and the independent controller verified P. No policy edit was made. The status listed the application leaf alone.
* A fresh session bound the CPU evidence, vTPM certification and quote and the NVIDIA NRAS tokens. The external check-bundle command returned zero for each pre-open T. Both pre-open verdicts were valid and authorized and compliant. The separately certified P-256 key and binding were used by verify-evidence on the post-open T. Both signatures were accepted, including the report of a violation. These checks do not prove a vendor-signed allocation of the GPU to the Pod. The UUID and attestation were observed on one NVML handle, with placement corroborated by the trusted host. The token verifier retains its hardware approval and key release flags at false.
* T samples span 1 to 3 in the grant arm and 1 to 2 in the withholding arm. The grant arm lacks the intermediate report 2. Sampling the latest Kubernetes object cannot establish an unbroken signed history. Use streaming archival by sequence before any claim of continuous coverage. No missing report was reconstructed. The evidence supports the two individual opens.
* The existing system relay exchanged prepare and confirm over pinned TLS. The device bridge held the probe until it received a separate signed single-use reply. The ordinary NVIDIA runtime created these probe containers. No change was made to the cluster-wide containerd runtime. The model-specific post-OCI bridge was installed as a static unit, verified and left inactive. The OCI admission of the actual model, its full file policy and its three live dispatch queries remain unqualified. The active probe does not test pre-exec interception. A future boot must establish fresh trust and provision the session-specific pins before any workload. An ephemeral OpenBao Transit issuer was used outside the VM.
* All results are paired engineering observations. This stage contributes zero measurements to the inference series. No throughput, error probability or H0/E10 readiness estimate follows.

## Failures and remediation

The initial OCI import exposed a tag without the requested digest alias. The activation script now checks the manifest before assigning the digest alias. The first instrumented agent failed kernel verification in lsm_bpf_lock and had four container restarts at inspection. The deployed kernel's BTF lists cmd, attr, size and kernel. The old three-argument declaration read offset 24 as the chained verdict. The kernel rejected the unbounded result. The new build declares the fourth argument and reads the chained result at offset 32. It preserves any earlier denial. The correction is specific to this ABI. There was no audit fallback or change to the access rules. The two device probes used only the corrected binary, with zero agent and manager restarts. Four LSM programs were loaded. Three links for exec, file open and connect were active. The optional BPF lock was not attached. The node's reported image identifiers are OCI index digests. Both match the imported indexes. Manifest digests and SHA-256 of both running executables also matched.

During the first cleanup, a private output filename collided with the GPU report filename. The controller recovered the Pod identity from the previously saved creation response, checked the UID against the independent observation and used a separate filename thereafter. Neither operation was repeated. Both cleanup checks raised a residual-state error. Both Pods and their decisions and policies were absent on the final read. File, network and execution rule maps were empty. Four configurations with deny_override=1 remained for vanished cgroups 13185, 13272, 14343 and 14430. RevokeCgroup sets deny override and clears rules. The agent later forgets tracking without deleting those configurations. No map entry was manually removed. The second application leaf was distinct from both preceding IDs. These results do not meet a zero-configuration cleanup requirement. Test safe retirement with checks for ID reuse and repeated reads before any extended series.

The local guard requested deallocation at 01:04:56 UTC. The controller recorded the off state at 01:06:24 UTC and an independent instance-view read returned PowerState/deallocated at 01:06:47 UTC. The interval from 00:56:04 UTC was 619.79 seconds. The compute estimate is USD 1.2017 at USD 6.98 per hour, excluding persistent storage, address, transfer and billing adjustments. The session ceiling was USD 9 and 60 minutes including at least 15 minutes reserved for shutdown. No other VM was managed.

## Replay

From the repository root, with Python 3.12 and cryptography 48 available, run

    c=campaigns/r1-r2-cpu-v2-20261209
    p="$c/protocol/H100-activation-20261218-A3"
    e="$c/experiments/HCPU/H100-install-20261218-A3"
    (cd "$p" && sha256sum -c SHA256SUMS)
    (cd "$e" && sha256sum -c SHA256SUMS)
    python3 -IB "$p/test_channel.py"
    python3 -IB "$p/replay.py" "$e"

The public replay checks the projections, identities, effects, event intervals, report verdicts, resource state and artifact hashes. It cannot verify the original private signatures. The original signed bytes, vendor tokens, protected host readings, SSH logs and detailed ledger remain private. The projection lists their digests. The private command is python3 -IB redact.py PRIVATE_LEDGER. The two simulated decision checks and local TLS tests are excluded from the hardware rows.
