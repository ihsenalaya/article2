# R8 GPU assignment consistency

A retained kubelet device checkpoint can outlive a deleted Pod. This offline check requires two matching live Pod reads, including UID, node, container ID, image, restart count, status and the host cgroup path and inode. A missing, terminating, replaced or exited Pod invalidates the association even if the device checkpoint still lists the requested GPU.

Run in this directory with Python 3.11+ and the unchanged sibling ../verify_pod_local.py. The replay uses the standard library and synthetic in-memory records.

    python3 -B -m unittest -v test_assignment
    python3 -B assignment.py "$PRIVATE_DIRECTORY"

The importable verify_pair(records, expected_uid=...) accepts a mapping of file names to UTF-8 bytes or strings. verify_folder(directory, expected_uid=...) accepts private files. Pass the independently pinned UID when available. The return value contains no raw identifiers.

For a new collection, capture pod.json, cri.json, cgroup, checkpoint and gpu.uuid before the observation. Then independently capture gpu-end.uuid, checkpoint-end, cgroup-end, cri-end.json and finally pod-end.json. Preserve a final API error as evidence. Never copy initial files into final slots. The optional pod.log correlates the CUDA UUID hash only. Use the sibling arithmetic verifier separately.

Exit 0 indicates consistent paired snapshots. Exit 2 rejects absent core evidence or a contradiction. Exit 3 marks an incomplete second read or missing GPU observation. Historical records with two Pod and cgroup reads but only one CRI and checkpoint remain incomplete. Matching bytes cannot establish independent acquisition, continuous liveness, boot continuity, freshness, attestation, enforcement or permission to release a key. The collector must authenticate and order the reads and retain evidence of any later deletion.
