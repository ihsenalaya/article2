# D1 closed Pod verifier

Run this script with Python 3.10 or later and cryptography, directly on Windows. The verifier uses a private, detached copy of one closed Pod directory and writes a JSON summary to standard output. It does not import the live controller or contact the guest, a cloud service or a key broker. No historical E10 request is issued.

```powershell
python -B -m unittest -v test_verify
python -B verify.py "$ClosedPod" --command-pin "$CommandSHA256" --enrollment-pin "$EnrollmentSHA256"
python -B verify.py "$ClosedPod" --command-pin "$CommandSHA256" --enrollment-pin "$EnrollmentSHA256" --platform
```

The optional pins represent the SHA-256 digests of the raw Ed25519 public key in `transaction/verifier-pub` and the complete bytes of `e10-broker/enrollment.json`. Obtain them through an independent authenticated channel. Without both pins, the summary explicitly reports that the origin was not independently pinned.

## Capsule contents

Keep the closed record private. The source directory must include

* `transaction/` with all TX commands, RX responses, readiness, begin, batch and close records, spec, expected context, enrolled identity and verifier public key
* `e10-broker/` with the enrollment, schedule, encrypted catalogs, reservations, requests, proof-of-possession records, replies and host signature records
* `archive/<uid>/` with the native prepared and published evidence bytes, including terminal reports
* `expected`, `external`, `pod-record`, `active`, `result`, `comparison.json`, `corroborated`, `removed-00.json` and `removed-01.json`

The optional platform path also needs the archived `bundle` and `nras/fixture.json`. It reuses the parent directory's Python checks for archived SNP, HCL, AK and TPM evidence. It verifies both NVIDIA ES384 JWT signatures at the recorded receipt time, the session challenge, device digest and selected GPU identity and version fields. It relies on archived VCEK and issuer trust anchors. It does not query current revocation status, validate fresh hardware evidence, or replay subsequent attestations. No raw private signing key or data key is needed. The public key, JWTs, signed frames, ciphertexts and wrapped keys stay out of the summary.

## Checks and boundaries

The default path verifies command signatures with Ed25519, recipient receipts and possession proofs with RSA-PSS, the native P-256 report chain using the operator's signed payload field names, and the domain-separated P-256 companion signature for each guarded release. It compares the independently archived native bytes to the committed tip and matches the exact request, protected response, ciphertext commitment, Pod, generation, policy, output IDs and receipt chain. It checks the presence of the two removal records and the controller's recorded numeric and assignment outcomes. It does not repeat the runtime checks or examine fresh kernel maps.

Fifteen altered messages per signed companion must fail verification. These modify the lot, request sequence, native report sequence, report bytes, challenge or one of ten session fields. They are correlated invalid-message controls. They cannot establish how a live broker would handle an already spent, correctly signed request. A signed refusal is retained separately from successful receipt and decryption. Control-arm receipts never count as companion signatures. Output counts refer to signed records and do not establish classification accuracy or GPU execution independently. No replay contributes additional hardware trials.

The eight synthetic tests use the D1 codecs and the original C1 countersigning serialization. They cover successful batches, a paired control, an adverse signed refusal, a missing closure, unaccounted frames, corrupted T, altered challenge, damaged signatures, and GPU token freshness. There is no model, hardware attestation or external key service in those tests.
