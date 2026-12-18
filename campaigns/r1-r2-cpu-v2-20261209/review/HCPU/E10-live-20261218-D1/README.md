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

## Q6 hold and separate Q7 series

The second [Q6 main checkpoint](../../experiments/HCPU/E10-live-20261218-D1/main-prefix-02/) includes 100 of 300 paired documents from two cycles. Twenty key deliveries produced 200 classifications with zero disagreement between the two arms. No ground-truth accuracy follows from arm agreement. The third cycle stopped during vLLM load. The [incident inventory](../../experiments/HCPU/E10-live-20261218-D1/q6-hold.json) records the first violation at report 9, file denials under the previously uncovered process subtree /proc/63 and two empty retirement reads. Eight attributable entries appear in the sampled agent log. The signed counters are larger and include the revoked interval. A truncated log cannot identify every denied access. There was no fourth successful Q6 main cycle and no delivery in the held cycle.

A new [epoch](../../experiments/HCPU/E10-live-20261218-D1/q7/freeze.json) starts at its first positive session. Q7 signs the two bounded /proc/62 and /proc/63 subtrees in addition to the prior /proc/64 and /proc/82. The same isolated single-container guard, exact device rules, network policy and default denial apply. The private PID namespace can still assign another number. All main, pilot and positive-session measurements restart with distinct reservation IDs, independent of the Q6 results. No Q6 row contributes to Q7. The paired documents, order, model, key process, binning and estimands are unchanged. Public slot labels are design coordinates, and the reservation map gives each physical cycle its unique identity.

### Offline verification

The D1 companion replay reads a closed, private Pod directory with `python -B negative/d1/verify.py PATH --platform`. The [Q6 positive replay](../../experiments/HCPU/E10-live-20261218-D1/q6-positive-replay.json) checked 68 native report signatures, ten signed companion requests, ten recipient proofs and 100 classified records. The verifier rejected 15 substitutions per signed companion. These correlated, retrospective comparisons exercise message bindings and do not count as separate live KBS refusals. The stand-alone replay uses the archived key material. Trust in the original platform pinning and the enrollment channel requires the live archive.

### Offline suite and classification measure

The first clean extraction of the Q7 sources omitted the A11 negative ledger and reported one skip. The [replacement suite](../../experiments/HCPU/E10-live-20261218-D1/offline-83.json) includes the original 798 comparisons and makes the ledger mandatory. A subsequent [expanded suite](../../experiments/HCPU/E10-live-20261218-D1/offline-120.json) added continuation, authenticated status, conditional removal and offline comparison tests. No software test increments an experimental denominator.

The [product check](../../protocol/E10-live-20261218-D1/plan/accuracy.py) is descriptive and post hoc. The HCPU selection uses a cyclic, sorted product order. The private check additionally reads the source CSV at the pinned hash and verifies all selected identifiers and product assignments. The first Q7 positive session matched 89 of 100 original product labels. There were eleven mismatches, including seven of 33 student loan records. No misclassification or unfavorable timing was discarded. This narrow, repeated corpus cannot estimate general classification accuracy. The four numerical sentinels are separate from product agreement.

## Primary paired result

The [complete Q7 cost series](../../experiments/HCPU/E10-live-20261218-D1/q7/main/) spans seven closed cycles, 300 document pairs, 600 classifications, 30 lot pairs and 60 separate test key deliveries. A distinct [20-pair pilot](../../experiments/HCPU/E10-live-20261218-D1/q7/pilot/) precedes them. Do not count the cumulative main-prefix snapshots as additional runs.

The two arms shared the protected Pod, GPU, model and warmed engine. Both checked a fresh decision and possession of the recipient key. The guard path additionally checked a signed native T and a fresh companion signature over the request. The control used an independent test ciphertext and key. This estimates the added cost of the gate in the measured deployment, including its controller round trips. It cannot isolate raw TPM cost or characterize an unprotected GPU. Delivery and completion time are inclusive and overlap.

| Endpoint | Matched pairs | Control mean | Guard mean | Guard minus control, 95% CI | Relative half-width |
|---|---:|---:|---:|---:|---:|
| Document classification | 300 | 24.031 ms | 24.079 ms | 0.047 ms [−0.490, 0.668] | 2.41% |
| Batch key release | 30 | 1,254.785 ms | 2,209.122 ms | 954.337 ms [907.811, 1,001.964] | 3.75% |
| Controller-observed completion | 30 | 3,457.874 ms | 4,944.536 ms | 1,486.662 ms [980.555, 2,019.536] | 15.02% |

These percentile intervals resample all ten lots 10,000 times, preserving repeats and both arms. None of the five endpoints reached the 1% relative precision target. The study has no pre-authorized sample-size increase for a missed target. The classification interval overlaps zero and cannot establish equivalence. There were no paired token disagreements. Each arm agreed with the recorded CFPB product for 267 of 300 classifications across 100 distinct complaints, each repeated three times. This is the same set of eleven unique disagreements per repeat. Inference outputs concern the selected, balanced sample only. The cost views do not constitute a complete functional evaluation.

## Q7 closure and issuer incident

The [complete cost analysis](../../experiments/HCPU/E10-live-20261218-D1/q7/analysis/) and signature supplement retain their original scope. The [private transcript replay summary](../../experiments/HCPU/E10-live-20261218-D1/q7/main-replay.json) covers all 452 native report signatures, 30 companion signatures and 60 possession proofs for the main cost comparison. The public exports include transcript digests. The replay uses the archived platform credentials and cannot establish the provenance of those credentials independently of the original trusted enrollment.

The [functional sequence](../../experiments/HCPU/E10-live-20261218-D1/q7/close.json) stopped at D1-Q7-valid-03. OpenBao returned HTTP 403 while the model Pod was held at the launch boundary. The original, narrowly scoped signing token was issued with a 60-minute lifetime in a three-hour reservation. The attempted signature was outside that lifetime. The denied request produced no D signature, model inference or lot delivery. Two table reads were empty. Two of ten positive sessions completed, one was held, seven were never issued. The time limit on the local Transit client is distinct from report freshness and the VM shutdown guard.

The controller creates a fresh session-scoped, non-exportable Ed25519 Transit decision key with the same access policy and a signing token bounded by the remaining authorization. It checks the new public key against Transit, preserves the old public anchor and changes both independently checked public pins with the workload namespace empty. Before a new functional cohort, both device controls must pass under the new issuer. No positive Q7 session is pooled with the new cohort. The distinct timing result did not need remeasurement.

## Q8 functional cohort

The [Q8 reservation plan](../../experiments/HCPU/E10-live-20261218-D1/q8/freeze.json) contains ten new positive starts under one new decision issuer. The verified model image, host boot, controller profile, agent instance, BPF table identities and enforce rules are unchanged. The issuer changed, so Q7 and Q8 positive sessions are independent inventories. A corresponding Q7 plan coordinate does not imply the old start succeeded. Every valid-NN directory is a cumulative prefix, never an incremental sample.

In the [new device qualification](../../experiments/HCPU/E10-live-20261218-D1/q8/controls.json), the allowed open succeeded. The withheld permission produced an attributed denial on the same major and minor device and EPERM. The signed reports changed from compliant to a violation only in the second control. Both controls ended with signed revocation and two empty reads. These are fresh qualification samples. A targeted device-open result alone does not demonstrate inference or interruption of computation.

## Clock observations and resumption

The third Q8 Pod terminated, its signed report chain was archived and the four model checks completed before a four-sample clock check failed. The controller's UTC duration minus its monotonic duration was 14,577,490 ns for the first sample, above the 5,000,000 ns limit. The subsequent three differences in the same set were −1,057, −1,607 and −1,167 ns. All four samples remain in the failed set. The brackets cannot identify the cause of the discontinuity.

The owner stopped new starts. It confirmed the initial agent, boot and table identity, the absence of pending Pods and the unchanged signed profile and issuer. Three separately recorded sets of four checks passed the original threshold before Q8 start 04. Their maximum absolute controller discrepancies were 1,266, 1,113 and 1,251 ns. The schedule resumed at the next unused identifier under the original shutdown deadline. The third session remains a functional observation. Its post-session clock set is unusable for timing. No estimate subtracts monotonic readings across hosts.

The [clock replay](../../protocol/E10-live-20261218-D1/plan/clock_spans.py) retains both the failed and repeated checks. A small difference between two controller durations says nothing about network transit uncertainty. Even the best sampled round trip in each of the three recovery sets implied a UTC half-width greater than 119 ms. Event ordering between hosts at a 50 ms resolution is unproven.

The [142-test replay](../../experiments/HCPU/E10-live-20261218-D1/offline-142.json) reran the original suites and the additional network collector tests from commit 00e48d8d4859c257163fe80f2374ed875902d292. No test was skipped. The verifier reproduced the Q7 cost figures byte for byte and replayed the two available Q8 prefixes. Synthetic witness inputs do not establish a denial on the hardware.

## Event identity and evidence scope

The [linkage audit](../../protocol/E10-live-20261218-D1/plan/q8_linkage.py) distinguishes the shared boot label from the fresh signed enrollment for each Pod. The C2 broker records a unique enrollment digest and enforces separate uniqueness constraints on Pod UID, recipient, assignment, nonce, challenge and binding. A separate challenge is consumed for every lot. The vTPM object and the boot label are intentionally reused. A boot label alone is insufficient to identify a request.

For a private replay, run the commands below from the D1 protocol directory with an immutable snapshot of the acquisition root and the corresponding public results directory. The enrollment check hashes the canonical enrollment, verifies the issuer pin, links the observed PID, container, cgroup, GPU, node and generation, and compares the SHA-256 of every report with the retirement ledger. The separate cryptographic replay resolves the command, recipient, companion and native signatures. Artifacts published as hashes cannot, by themselves, authenticate a private key origin.

```sh
python3 -B plan/q8_linkage.py "$archive" "$results/q8" --count 8
python3 -B negative/d1/verify.py "$closed_pod" --platform
```

The [public inventory](../../protocol/E10-live-20261218-D1/plan/coverage_d1.py) keeps the 24 functional conditions in the design. The pilot, 300 paired documents and 1,000 signatures retain separate denominators. A functional record may support only a component of a condition. For instance, a targeted device-open probe records an operating-system effect without testing inference. A single post-withdrawal request cannot measure the onset of a sustained refusal. Retrospective comparisons, partial earlier cohorts and synthetic tests leave the corresponding physical cells unfilled.

## D1 shut down with an incomplete functional inventory

The [eight verified Q8 Pods](../../experiments/HCPU/E10-live-20261218-D1/q8/linkage.json) contributed 80 distinct lot challenges, 80 test-key releases and 800 classifications. The [cryptographic replay](../../experiments/HCPU/E10-live-20261218-D1/q8/valid-replay.json) checked 549 native signatures, 80 signed companions and 80 proofs of possession. The [product check](../../experiments/HCPU/E10-live-20261218-D1/q8/products-valid-08.json) recorded 712 matches in 800 predictions, with the same eleven disagreements on each pass through 100 documents. The [analysis](../../experiments/HCPU/E10-live-20261218-D1/q8/analysis/) represents Q8 only. Cost is reported independently in Q7.

The [ninth reservation](../../experiments/HCPU/E10-live-20261218-D1/q8/hold-09.json) reached a verified result fence at report 72 after ten deliveries. The lease guard closed during cleanup. The signed output boundary and ten recorded batch outcomes were retained. No exit-stream verification, final settled chain, final model comparison or pair of empty table reads supports counting that reservation. The tenth slot was never reserved. There is no physical withdrawal, violation, recreation or functional permission pair in this lease.

Two clock checks must be distinguished. The [108 command probes](../../experiments/HCPU/E10-live-20261218-D1/clocks/) compare elapsed times within individual commands. One four-sample set failed and none established 50 ms cross-site resolution. The separate lease supervisor compared elapsed UTC and elapsed controller boot time since reservation. The latter gap exceeded 5 s. A diagnostic read shortly after interruption measured about 5.027 s. A later reading gave 5.196 s. These sparse observations cannot distinguish all adjustments, drift or scheduling effects. A short check returning to normal could not restore the accumulated margin. No clock or threshold was reset.

The guard blocked the commands that would normally restore the temporary runtime configuration and verify the terminal tables. The [lease receipt](../../experiments/HCPU/E10-live-20261218-D1/lease-summary.json) confirms deallocation. It cannot certify restoration. A future acquisition must first identify and retire only the previous owned workload and verify restoration against the recorded template under an independent shutdown guard.

The [retrospective contrasts](../../experiments/HCPU/E10-live-20261218-D1/q8/contrasts/) cover 144 comparisons clustered in eight Pods. All 128 binding comparisons and eight expired-time comparisons were rejected. Eight incomplete-report comparisons are unsupported because changing a signed status would invalidate the signature. These are replay checks with correlated failures. They contribute zero separate live negative sessions.

Recompute the [inventory](../../experiments/HCPU/E10-live-20261218-D1/coverage.json) from the D1 protocol directory with `python3 -B plan/coverage_d1.py`. Eight of 240 functional trials have closed positive-session evidence. The 232 other planned cells include the held attempt. These denominators exclude the paired and signature supplements.
