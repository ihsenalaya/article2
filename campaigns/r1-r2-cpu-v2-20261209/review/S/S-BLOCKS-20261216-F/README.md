# Independent block audit of the S00-R4-C startup experiment

The R4-C estimand is the proportion of new Pods with at least one independently received marker on TCP 32181 whose connection began before activation of that application's own leaf. There are 30 randomized blocks of four Pods. Each contains one observation per version and launcher condition. S3 reuses those calls. No pilot, challenge or historical Pod enters this denominator. The archived 44 starts belong only to S00-R3-20261216-A3-02.

The earlier S00-R4-20261216 qualification stopped at SC08 before pilot or formal acquisition. The subsequent S00-R4-20261216-B attempt reserved pilot-01 and stopped before Pod creation when the default ServiceAccount was unavailable in the new namespace. The hash-pinned B reservation excludes that trial identifier from the new cohort. The S00-R4-20261216-F attempt keeps the identical SR4 slot matrix and seed. The checker rejects reservations, observations and qualification records bearing either earlier identity.

## Read-only replay

The checker does not import S acquisition or verification code and has no path to reserve, issue, release or publish a trial. Run from a full checkout at the archived revision with Python 3.10.12, cryptography 48.0.1 and Matplotlib 3.10.9. The tests use a temporary subdirectory for synthetic outputs and remove it automatically. The text regression transcript omits elapsed time.

```bash
set -euo pipefail
c=campaigns/r1-r2-cpu-v2-20261209
d="$c/review/S/S-BLOCKS-20261216-F"
(
    cd "$d"
    sha256sum --quiet -c SHA256SUMS
    python3 -B -m unittest -v test_blocks 2>&1 |
      sed -E 's/Ran ([0-9]+) tests in .*/Ran \1 tests/' |
      diff -u regression.txt -
)
```

On an **immutable checkout of actual R4-C data**, run the following command at a verified block boundary. The destination must be new. The checker refuses to choose a convenient subset of segments or an earlier prefix of an interrupted block.

```bash
out="$(mktemp -d)"
python3 -B "$d/check.py" --out "$out/checkpoint"
(cd "$out/checkpoint" && sha256sum --quiet -c SHA256SUMS)
```

Use the stricter final check after the last segment has been released and archived.

```bash
python3 -B "$d/check.py" --complete --out "$out/final"
(cd "$out/final" && sha256sum --quiet -c SHA256SUMS)
```

A missing ledger, a partial block or a hold prevents a successful read. Checkpoint mode is descriptive even at 30 blocks. Final mode also requires 120 unique verified and cleaned starts, all four arm counts of 30, 120,000 reconciled calls, the final segment manifest, restoration and recorded deallocation. These are scientific audit gates. Real resource state and budget supervision remain operational checks.

## Cohort and integrity

The master roster in protocol/S00-R4-20261216-F/slots.csv has SHA-256 `88f4916f87ed6f6fd14e496a640efaa732c6a1b705d57d5e20e52dc7daeffa48`. The first experiment directory is S00-R4-20261216-F. A clean interruption can be followed by S00-R4-20261216-F-B02 and then -B03 in order. All share slots SR4-001 through SR4-120. Each segment must have its own protocol, worker boot, lease, qualification with four fresh pilots, freeze and ledger. A successor starts at the next unused whole block. Its descriptor links the previous series and ledger SHA-256. A closed prefix also needs its stop record, restoration and released instance states. Reusing an old identity, issuing a slot twice, moving an arm or changing boot within a segment fails the audit. The read-only audit has no recovery path for an incomplete block. Keep all evidence of the interruption.

The reference is the v1.0.0 derivative with the failed-plan leaf cleanup journal. The manifest must match images.json after applying leaf.json. The checker pins the actual agent, probe and launcher image digests, including the derivative override. It checks generated files against the frozen versions, per-slot hashes and custody links. The SHA-pinned A3-02 table supplies an explicit exclusion set for historical UID, trial, decision, policy, container and boot identities.

## Measurement and attribution

* Each admitted pilot, formal Pod, SC02, SC03, SC04, SC08 and SC09 fixture needs its own namespace-ready.json receipt. Validate the namespace against the submitted fixture and API metadata, a default ServiceAccount identity and resource version, the read count and an elapsed time below 15 s. For launcher workloads also verify the kube-root-ca.crt ConfigMap identity and the exact projected CA and credential paths. Check the source order before Pod creation and reject reused namespace or object identities. The receipt records the pre-admission read. It does not expose a credential or establish that a prerequisite could never change after that read. A failed prerequisite is a setup failure and contributes no startup observation.
* Check the agent, maps, policy generation and application identity before and after the active capture. The launcher and probe have separate kernel traces and leaves. The signed T representative may be the sandbox. Its counters aggregate tracked leaves and cannot assign a particular effect to the probe.
* Reconstruct the public D payload, D and P hashes and application binding. Verify the T signature with the independent T00 reader and the key pinned for this arm. Compare the archived external verdict and its two booleans. A valid violation remains eligible. Raw issuer tokens, private keys, redacted addresses and omitted unrelated calls are not recoverable from the public archive. The public reader checks the issuer attestation and digest linkage. Rechecking the original D signature requires private custody.
* Rebuild connect entry and return pairs. Prove one-to-one thread and syscall assignments by excluding unmatched alternatives and alternating cycles. Verify times, PID, TID, leaf, port, result, hook and receiver identity. A refusal requires an attributed deny verdict, EPERM and no matching receipt. Preserve receipts even when a hook reports deny. Keep unobserved pre-activation hooks separate. Check each positive control and require the complete schedule of 500 pairs at 20 ms per Pod.
* Use worker CLOCK_MONOTONIC alone for phase. Both the activation interval and the recorded entry precision of 1 microsecond matter. An overlap is indeterminate and blocks completion. Independently bracket worker events in the pilot domain from adjacent TQ1 samples. Reject local gaps above 2 ms and intermachine widths above 50 ms. The lease clock is separate.
* Check the control transcripts and delayed SC09 observations, including the same worker, uninterrupted agent, same map identities, both parent trajectories, HTTP 409, post-conflict update and readback for retry, and delayed reads at least 169 s after removal. Empty rule sets are required. The protocol allows only the specified deny-only residual configurations. SC06 is inapplicable on the OCI-only path. Archive replay cannot establish the authenticity of unavailable private control-plane inputs or repeat an Azure instance query.

## Paired and stratified estimates

The output contains the separate pre-admission identities and read budgets in namespaces.csv, the Pod identities, latency and uncertainty summaries in evidence.csv, stratum and all-R4-C cell counts in cells.csv, within-block contrasts in blocks.csv, and paired estimates in paired.csv. The signed contrasts are revision minus derivative for a fixed launcher condition, and S2 minus S1 within each version. The primary binary endpoint weights each Pod once. The combined difference weights each complete block equally. The outputs also show forbidden effects after activation, actual positive controls, missing hooks and contradictions by port. Negative execution latencies indicate execution before the end of the effective activation interval.

Wilson 95% limits describe the observed proportions in a cell. The two-sided exact McNemar calculation uses the discordant blocks for each contrast. For paired risk differences, 10,000 percentile bootstrap draws resample whole four-Pod blocks within each segment and worker boot, retaining the original stratum sizes and sharing each draw across contrasts. The seed is 2026121604. A single block contributes no within-stratum variation. If every stratum is a singleton, bootstrap limits are withheld. Degenerate intervals and singleton counts are flagged. These summaries condition on the observed boots. They cannot establish equivalence or population-level variation across boots. The four contrasts are descriptive and unadjusted for multiplicity.

The PDF and SVG show proportions and every block outcome in roster order with the same vertical cell order in both panels. Dashed divisions identify segment boundaries. Grey cells represent unobserved blocks. The output summary and SHA256SUMS distinguish verified checkpoint data from a complete replay.

## Regression scope

Twenty-one tests cover the frozen plan, separate failed qualifications, namespace readiness and projection checks, 29 possible internal stop boundaries, synthetic two- and three-boot continuations, repeated, incomplete and foreign reservations, prior identities, changed leases, altered stop records, adverse outcomes, assignment collisions, clock uncertainty, stratified estimates and vector exports. The two-boot fixture deliberately places all synthetic effects in the revision. The prerequisite inventory test pairs synthetic readiness metadata with archived public B manifests only to check schema compatibility. No synthetic row survives the test.

The archive-only test checks the unchanged A3-02 hold, its 11 blocks and its four excluded pilots. It recovered 44,000 calls including 22,000 witness receipts, 1,099 forbidden receipts initiated before activation, zero later forbidden receipts and 20,901 attributed denials. Of 300 deny-labelled receipts across both ports, 150 concerned the forbidden port. The replay retained 1,898 calls with no observed hook. The maximum measured local gap was 113,569 ns and the largest reconstructed intermachine width was 17,520,205 ns. None of these counts is a target for R4-C. These tests alone establish no R4-C observations or live qualification.
