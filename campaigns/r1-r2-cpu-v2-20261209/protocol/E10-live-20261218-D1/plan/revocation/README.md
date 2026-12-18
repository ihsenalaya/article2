# D1 NV1 withdrawal receipts

This offline tool examines closed successive trials of the withdrawal branch. A prefix of length *n* starts at D1-F-revoke-01 and ends at D1-F-revoke-*n*. A missed, failed or open reservation prevents a later trial from taking its place.

## Reproduction

Run in this directory with Python 3.11 or later. The private replay and the synthetic tests require `cryptography`, the existing D1 integration sources and the A8 retirement module reused by A11. The public check uses the Python standard library alone.

```sh
python3 -B test_export.py
python3 -B export.py --root "$d" --out "$public" --count 1
python3 -B replay_public.py "$public"
```

Here `d` is the private D1 root containing the NV1 freeze, reservations and per-Pod folders. The output must be a new directory outside the private tree. Set the count to the number of consecutive verified trials, up to ten. Partial and failed archives stay private. Keep previous prefixes and never sum their counts.

The exporter checks the frozen D1 slots and generated NV1 source hashes without executing any controller from the archive. For every closed slot, it matches the reservation, return code, outcome, verification marker and signed transaction. It replays 11 Ed25519 commands, 13 recipient responses and four RSA-PSS possession proofs, then checks the archived broker challenges and replies. The first three batches must have distinct bound documents, wrapped-key deliveries, signed successful decryption receipts and thirty model outputs. The checkpoint follows the warm sentinel and the end of inference.

The conditional API request names the decision owner, UID and resource version observed immediately before deletion. Replay checks its response record, the final unpaginated absence readback, the guest acknowledgement and the signed fourth request. It separately records the preceding report's validity and compliance, the broker's decision, actual delivery and the absence of a fourth payload and decryption. A contrary grant remains visible as an unexpected grant. It cannot count as a confirmed refusal. The post-withdrawal protocol conveys status only. The model was finalized before the conditional deletion.

Retirement replay checks recorded report hashes and sequence, a live result boundary, continuity of identity and authorization, and two empty map reads. A checked archive receipt is evidence of the original verifier's decision. This replay cannot establish the provenance of the archived public points, reproduce the confidential platform attestation, inspect the wire outside the recorded transaction or independently recreate the original API connection. The API response body is represented by its recorded digest. No key material or workload text enters the public view.

## Timing limits

All exported durations are differences on the external controller's local monotonic clock. The third grant timestamp is the recorded end of the broker's positive response. The DELETE round trip includes the authenticated adapter invocation. Confirmation is the completion of the authoritative absence readback. The fourth-request timestamp is the broker's start of processing for the next challenge, and refusal is timed at the end of that broker call. The time from confirmation to refusal includes the intervening control steps and the proof exchange. It cannot identify when revocation became effective inside the system. One observed request after removal provides no sustained-denial window. No cross-host subtraction or absolute clock-error estimate is used.

The public tables retain slot identifiers, summary counts, timing differences and aggregate evidence commitments. Their checksums and arithmetic are reproducible without the private tree. Public replay has no direct access to the signed packets or source identities. Pin the export hashes independently. Synthetic tests use disposable software keys and artificial times and make no contribution to the hardware inventory.
