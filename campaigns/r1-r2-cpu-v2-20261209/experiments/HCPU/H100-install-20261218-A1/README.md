# H100 installation A1 · 18 December 2026

This record covers installation only. No inference, key release, H0 measurement or E10 observation was performed. The new executables were built from 7101769f387f07572b78fb3a90954ae1ec68c66a. See the [package record](../../../protocol/H100-R7-20261217/environment/build.json) and [preparation procedure](../../../protocol/H100-R7-20261217/environment/README.md) published in 7d9674bb617481696f804da820620715daa2eaba.

The sole target was the existing confidential H100. The controller armed its Azure shutdown schedule and retained an earlier local stop. [Session events](events.jsonl) use the local controller clock. [Installation output](install.log) uses guest UTC. These records are operational logs. The two clocks were not compared for experimental latency. SSH initially timed out and then refused the connection during boot. The pinned connection succeeded at 00:13:44 UTC. [Transfer output](transfer.log) records the package digest check. The [archived installer](installer.sh.txt) targets this single run and is not an idempotent installation command.

## Installed state before deallocation

- The recorded kernel and loaded module met the entry conditions of 7.0.0-1019-azure-fde and 595.91.07. K3s reported v1.37.4+k3s1. Ubuntu provided python3-cryptography 41.0.7-4ubuntu0.4.
- The host wrappers, assignment observer and one-shot relay were installed. The relay unit was loaded and inactive. Both OCI archives were imported into the k8s.io containerd namespace. The reported digest references match the package record.
- Kubernetes established the decision, policy and evidence CRDs. Two namespaces, the isolation policy, two service accounts and the unbound agent ClusterRole were created. The operator, agent and inference templates remained inactive. The existing NVIDIA plugin was preserved.
- The active containerd configuration retained SHA-256 de4a4afa4ca30e777da8331e8f26bad3616c4fce89cf0c38ea81bf4387c0ce36. This installation left the native NVIDIA handler in place. No activation of a gated inference runtime is claimed.
- Future work requires the independent live authority, authenticated relay certificates, the protected dispatch client, certification of the T signing key, fresh device-to-Pod evidence and a controlled K3s transition. The prior model cache has not been requalified.

## Resource closure

The session started at 00:11:06 UTC. Deallocation was requested immediately after installation. The controller confirmed PowerState/deallocated at 00:15:09 UTC and a further instance view confirmed it at 00:15:40 UTC. The conservative reservation-to-confirmation interval was 242.51 seconds. At the observed Azure Linux retail price of USD 6.98 per hour, estimated compute was USD 0.4702. The approved ceiling was USD 9 and 60 minutes including 15 minutes reserved for shutdown. Storage, address and transfer charges are excluded from this compute estimate. Private infrastructure identifiers, account data, keys, raw host snapshots and cloud credentials remain outside this record.
