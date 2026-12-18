# Q7 and Q8 negative comparisons for closed Pod captures

This Windows-only review program has no API for key release, signing, Pod creation, host access or network traffic. It uses the parent D1 verifier, its archived platform checks and the C1 verification functions used by C2. Installation requires Python and cryptography. No WSL, cloud credentials, guest credentials or private keys are required.

## Run

From `negative/d1`, set a PowerShell array `$Pods` to the ten detached, closed Q7 Pod directories in any order. Keep the output directory outside every input capsule and use a new path for each execution. The default cohort is Q7.

```powershell
python -B contrasts/compare.py --out $OutputDirectory @Pods
```

For Q8 use a separate array of closed Q8 capsules and a separate output directory.

```powershell
python -B contrasts/compare.py --cohort Q8 --out $NewQ8Directory @Q8Pods
```

The summary schemas are `rg-e10-q7-contrasts/v1` and `rg-e10-q8-contrasts/v1`. Each invocation accepts a single cohort, including in partial mode. No comparisons cross epochs.

Optionally add `--pins $TrustedPins` with a private JSON mapping from each physical slot name to its independently recorded `command_sha256` and `enrollment_sha256`. Without independent commitments, the analysis relies on the origins of the archived public keys. Scope and output are unchanged. The optional `--allow-partial` flag permits descriptive checks on two to nine closed positive capsules. At least two recipients are necessary for the cross-recipient check. The default is ten distinct positive captures.

The process requires all parent verifier inputs including `bundle` and `nras/fixture.json`. All native report, command, receipt, possession, companion and archived platform checks run before a capsule is accepted as a comparator. The physical slot `spec.uid_slot` must match `D1-Q7-valid-XX` for Q7 or `D1-Q8-valid-XX` for Q8, where XX ranges from 01 through 10. Both require the matching `parent` value `D1-F-valid-XX`. Q8 additionally requires `previous_epoch` equal to `D1-Q7-valid-XX` with the same suffix, preserving the lineage without including the earlier observation. Every capsule must contain ten positive signed guarded exchanges in order. The cohort rejects repeated physical slots, UIDs, enrollment nonces and challenges, assignment digests, bindings, recipients and first request nonces. The same boot label can occur across distinct authenticated contexts.

Only `summary.json` and `conditions.csv` are written. They contain aggregate outcomes and co-failures without subject identifiers, record identifiers, public or private keys, ciphertexts or complaint text. Exit status 1 indicates an unavailable or invalid input, missing prerequisite or output error. Status 2 means a planned negative comparison produced an unexpected outcome. Status 0 means the processor completed. Read the unsupported counts separately.

## Estimand and limitations

The contrast unit is the initial authenticated enrollment and first signed guarded request of one positive Pod. Full-capsule screening does not add observations to the contrasts. Ten physical Pods provide at most ten comparisons per condition. The 18 conditions are correlated within each Pod. All are historical software comparisons. New hardware denials, new physical negative trials and new key releases remain zero. A synthetic cohort exercises the software and cannot establish experimental outcomes.

* **Key certification and boot.** The checker removes the certification signature or changes one bit of the expected PCR composite and rechecks the cryptographic record. The original signed TPM quote stays unchanged.
* **GPU freshness and assignment.** Both recorded ES384 tokens are verified again at the original receipt time plus 61 seconds. Additional expiration failures are counted separately. Changing the mapped GPU invalidates its assignment digest. This comparison cannot demonstrate a physical GPU reassignment.
* **Cross-session, D, P, generation, UID, node and cgroup.** An altered input is checked against the unchanged signed companion. For each native identity field the original T is also evaluated against the changed expectation. Multiple failure mechanisms are reported for the same contrast.
* **Recipient, challenge, sequence and lot.** Each original possession signature is tested against another independently enrolled recipient in cyclic physical-slot order. Changing the request nonce exercises pending-request equality and both signatures. The original sequence-one request is presented to the checker against a sequence-two pending record or a lot-two pending record. These checks cover pending-request equality. They cannot establish the behavior of a live replay cache or a live decryption attempt.
* **Signature.** One bit of the original T signature's P-256 r coordinate is changed. The signed payload is checked for byte equality before verification.
* **Quality.** An altered conformance status breaks the signed payload digest. The case is recorded as unsupported because an authentic signed incomplete T is unavailable from a positive comparator. The original signed report is evaluated at its heartbeat plus 16 seconds. Additional age or expiry failures prevent attribution solely to heartbeat freshness.

The public source can be tested using `python -B -m unittest -v test_compare` from this directory. The tests generate ten temporary synthetic identities, signed synthetic evidence and 100 encrypted synthetic batches per cohort. They check full and partial Q7 and Q8 cohorts, missing and repeated slots, signature tampering, incorrect ancestry, unsupported cohorts and cross-epoch mixing. All fixture files are temporary and contain no real guest records.
