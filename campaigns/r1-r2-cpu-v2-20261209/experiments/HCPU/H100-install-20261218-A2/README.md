# A2 · Commissioning the report signing key

The [commissioning source](../../../protocol/H100-activation-20261218/README.md) was used on the same confidential H100 as [A1](../H100-install-20261218-A1/README.md). [Build metadata](build.json) identifies the executables. [Events and private evidence digests](projection.json) are a disclosure-limited projection. All times are UTC.

## Observations

The start request was issued at 00:25:10 on 18 December 2026. SSH was temporarily unavailable during boot. A pinned SSH connection was established at 00:26:45. The [installer](install.sh.txt) placed the H0 dispatch client and enrollment tool on the guest. The dedicated controller signed the guest transport certificate request. Private TLS keys were kept on their respective systems. The two model manifests remained pending.

The external control host matched the virtual TPM attestation public key and PCR composite to the earlier independently verified Azure guest record. The external HCL check succeeded with the SNP signature, guest policy, VM identity and launch measurement checks. The TPM created a PCR-bound P-256 report key in a previously unused persistent slot. At 00:27:00 the independent verifier accepted the AK certification and quote bound to a new enrollment challenge. The name of the public object was recorded for future sessions. The evidence is specific to this commissioning exchange. Public digests support record identification. Rechecking signatures requires the protected evidence and original trust references.

## Limits

This result does not establish a hardware-bound T for an application. No workload session, policy deployment, live verification of GPU assignment or end-to-end admission occurred. The K3s operator and agent remained inactive. The relay certificates alone do not establish an active authority. No model ran and no data key was released. The next controlled integration must bind the active Pod and its GPU to D, P, the real leaf, observed enforcement and fresh signed T before a numerical comparison. New control-path components prepared after closure are explicitly separated in the source note.

## Closure

The installation controller requested deallocation at 00:27:02. Azure confirmed PowerState/deallocated at 00:28:06 with an additional instance view at 00:28:16. The approved ceiling was 45 minutes and USD 7 including 15 minutes reserved for shutdown. The elapsed interval was 178.11 seconds. Estimated compute was USD 0.3453 using USD 6.98 per hour, excluding disks, address and transfer. This is separate from the A1 installation interval.
