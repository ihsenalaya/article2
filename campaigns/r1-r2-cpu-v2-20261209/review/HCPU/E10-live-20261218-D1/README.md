# E10 D1 | Hardware evidence and open cases

## Measured supplement

The dedicated confidential H100 guest produced 1,000 P-256 signatures over unique challenges after the authorized device control and cleanup. Median signing time was 1.609 ms, p95 was 1.674 ms and p99 was 1.859 ms. The full sequence spanned 1.627 s on the guest monotonic clock. These observations measure the signing operation alone. They exclude inference, network transfer and key delivery.

The [public transcript](../../experiments/HCPU/E10-live-20261218-D1/vtpm-cost/) includes relative times, digests and signatures. Replay with `python3 -B plan/collect.py replay ../../experiments/HCPU/E10-live-20261218-D1/vtpm-cost` from the D1 protocol directory. Checking the link to the certified vTPM object, the private enrollment and the derivation of the signed digest requires the private archive.

## Incomplete initial handoff

The [first device controls](../../experiments/HCPU/E10-live-20261218-D1/controls-01.json) showed a successful open with a grant and EPERM without the target permission. The respective post-open T reports were valid and compliant, and valid with a violation. Each Pod was removed and two empty table reads were recorded. Both last reports still indicated authorization. No terminal revocation report was observed. Absence of that report does not establish that the policy remained effective after removal.

D1-F-valid-01 was reserved but failed the device evidence precondition before Pod creation. It is permanently consumed. The follow-up qualification keeps each new device probe alive after D deletion while polling for an actual signed revocation before Pod removal. The model workload, policy, evidence checks, authorization rules and budget remain unchanged. The new start has a distinct identifier. Both control pairs are retained outside formal model counts.

## D1 qualification and gated retries

[Second controls](../../experiments/HCPU/E10-live-20261218-D1/controls-02.json) had distinct UIDs and both ended in a verified revoked state at sequence 6. The operator retained the control Pods until the authorization transition could be observed, before collecting two empty table reads. These are control observations only.

* D1-Q2-valid-01 was held at the OCI boundary. D creation and the status mutation were acknowledged. No matching P appeared in 13 reads. The controller removed the held Pod and checked residual tables. This trace cannot distinguish a delayed controller watch from another reconciliation failure.
* D1-Q3-valid-01 passed pre-execution D, P and T, launched vLLM and proved possession of the recipient key. The KBS stopped on an incomplete D collection before delivery. The original controller requested a generic JSON list, which carried no usable collection resourceVersion. The successful possession proof and the attempt at lot 1 are retained. The final chain had 65 archived reports.
* D1-Q4-valid-01 uses [the typed collection reader](../../protocol/E10-live-20261218-D1/gate_q4/live_gate.py), which reads the raw API endpoint, requires the expected resource kind and API version, and rejects absent collection versions and pagination. All other identity, decision, signature, policy, evidence and delivery checks are retained. Run `python -B -m unittest discover` from the gate_q4 directory. The raw live read was independently confirmed before this start.

The initial handoff and every retry have separate reservations. None of their incomplete records may be pooled into one valid 10-batch run. The two measured control pairs and the signature supplement retain their own denominators. Cost inference requires distinct completed cycles with matched document identities.

The worker and controller use their respective monotonic clocks for local elapsed time. The cross-machine SSH timing probes do not justify sub-50 ms ordering. No end-to-end delay was computed by subtracting timestamps from different machines.

## Protected model sessions

The Q4 attempt stopped on signed file-open violations under the private namespace path /proc/62. The original signed launch profile covered the process subtrees /proc/64 and /proc/82. The first adaptation (Q5) signed only the four observed paths. Three further reads of stat, limits and mounts were denied. Both attempts remain adverse observations with no key delivery. The Q6 profile adds the signed /proc/62 task subtree under the same directory-policy mechanism. Host PID and shared PID namespaces are excluded, with one application container. Device permissions, default deny and network policy are unchanged. This workload-specific profile cannot establish portability to arbitrary future process numbers.

The first Q6 completion covers ten unique lots and 100 classified records under ten separate key releases. The word “classified” describes a completed operation. It does not claim agreement with ground truth. The [first public export](../../experiments/HCPU/E10-live-20261218-D1/valid-01/) contains relative timings and transcript digests. The measured reservation is D1-Q6-valid-01, linked to the first valid-session design cell. The design identifier on derived rows is not evidence that the earlier reservation succeeded. Authenticated receipt verification, model execution and the assignment record require private evidence. The inventory is partial.

## Paired cost measurements

The [pilot](../../experiments/HCPU/E10-live-20261218-D1/pilot/) has 20 matched document pairs, 40 classifications and four real releases of test keys. It is excluded from the 300-pair target. The first [main checkpoint](../../experiments/HCPU/E10-live-20261218-D1/main-prefix-01/) contains only completed paired cycles. Checkpoints are cumulative. Never sum them. Both arms use the same protected inference path. Inference and key-release timing are local to the measuring host. Document pairs share lot-level exposures.

Replay each directory with `python -B plan/cost.py replay PATH` from the D1 protocol directory. Positive model observations alone cannot establish the negative key-release controls.
