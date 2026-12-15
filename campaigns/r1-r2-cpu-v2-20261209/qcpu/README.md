# QCPU — CPU qualification

Plan P00-R1-20261215. This directory contains engineering checks only. The number of formal repetitions is zero.

Read the [local checkpoint](review.md), [Azure observations](cloud/README.md), [collector recovery](recovery/README.md) and [one-hour writer and optional lock results](continuity/README.md) in order. Run the [combined offline replay](continuity/reproduce.sh) from the repository root. The [timing limitation and decision rule](continuity/clock-method.md) apply before any latency interpretation. The author accepted functional QCPU. The [Azure timing qualification](timing/README.md) records the local and inter-host limits and has a [separate replay](timing/reproduce.sh). No formal run is authorized.

## Qualification contract

Use source 1da5ef67c206fa003764fdded601aa2b0839d746 for the initial local build. Compile in an isolated Linux amd64 tree from git archive, with the module files read-only. Exclude credentials and untracked files from the build. Pin project artifacts by digest. Verify both Go modules and compare the replay of the three archived releases with the frozen summary. Run a dedicated two-node kind lab in audit mode. Keep each policy and evidence stream until closure. Use fresh run-specific names in the shared evidence namespace. Count every signed revision in scope, including failures and unappraised revisions. Require an exact reference, generation, digest and live Pod identity. Score completeness separately from authorization.

Record interruptions as separate attempts. Never overwrite an earlier observation. Confirm a remote checkpoint before running a workload. Use a single writer. Stop at an unverified prerequisite. No hardware enforcement or external trust claim follows from a kind result.

## Cloud gate

Use only the dedicated CPU control plane, pilot and worker A, adding B only for a separately identified two-worker check. Verify the access path, current reservations, shutdown targets, clock bounds, active kernel, CNI, runtime, cgroups, hooks, external verifier and image identity before measurements. Do not change access grants. Require verified deallocation for all released machines. No GPU or historical-node substitution.
