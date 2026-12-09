# Corrected agent image validation on kind

The corrected RuntimeGuard image built from commit `b123e68480289f555620349baa0ef6b84db7bafe` was imported into a dedicated two-node kind cluster. The worker's containerd inventory reports the exact OCI manifest used to prepare the Azure pilot. The live agent image ID and the signed policy refer to the recorded build.

A disposable Pod executed ordinary reads under a signed fixture decision. The unchanged verifier accepted the first signed receipt. It reported an evidence age of 1 second at verification. The Kubernetes object carried the current Pod UID and an empty revocation timestamp. RuntimeGuard reported `evidenceMode=simulated` on kind. Real file denial and the three permission generations were reserved for the archived-kernel Azure pilot.

The first setup attempt stopped because the local key-generation helper had not been built. The helper was compiled from the repository and the same dedicated cluster was reused. The cluster was deleted after exporting the signed proof and verdict.

The [agent image input](agent-image-input.json) records the manifest, config and archive SHA-256. The [build bases](build-base-images.txt) record the resolved base image digests. [Environment](environment.json), [proof](receipt-01.json), [verdict](receipt-01-verdict.json), [cleanup](kind-delete.log).
