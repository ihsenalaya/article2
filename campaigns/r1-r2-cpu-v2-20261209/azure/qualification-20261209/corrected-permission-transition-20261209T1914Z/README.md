# Corrected agent pilot interrupted by the cgroup check

The corrected RuntimeGuard image imported and ran on both archived-kernel Azure workers. It used the manifest already verified in the dedicated kind cluster. The first signed decision permitted reads and the continuous journal records 157 successful attempts. [Image identity](qualification/transition-image-running.json), [kind validation](../../local/corrected-agent-kind-20261209T1914Z/README.md).

The verifier accepted two signed proofs for the first policy generation at their observed receipt times. The old evidence object carried a previous Pod's revocation timestamp. The two accepted receipts carry the current Pod UID and an empty revocation timestamp. [Evidence journal](transition-evidence-watch.jsonl), [verifier appraisals](transition-appraisals.jsonl).

The pilot's convergence gate expected the Pod parent inode in the list of applied cgroups. The agent applied the policy to the two leaf directories within that parent. An independent worker inventory found both leaves and verified the proof's cgroup identity. The gate interrupted this sequence before the independent effect read and before the withdrawal and restoration decisions. The retry verifies the observed leaf directories and repeats all three decisions. [Worker inventory](first-worker-cgroup-tree.txt), [cgroup replay](first-cgroup-replay.json).

This run contributes zero formal repetitions. The previous image configuration was restored before Azure deallocated the four machines. [Original protocol](../../protocol/roadmap-v2-original.md), [deallocation](deallocation.jsonl), [Azure power states](final-power-state.json).
