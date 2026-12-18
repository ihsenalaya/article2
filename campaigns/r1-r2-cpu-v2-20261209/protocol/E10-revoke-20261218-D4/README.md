# D4 NV1 withdrawal receipts

This offline tool examines closed successive trials of the withdrawal branch. A prefix of length *n* starts at D4-F-revoke-01 and ends at D4-F-revoke-*n*. A missed, failed or open reservation prevents a later trial from taking its place.

## Reference and acquisition identities

The private D4 root must contain `design.json` with the original D1 design. The canonical SHA-256 is `7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c`. Each D4 trial maps to the D1 block with the same repetition, case and family. The public manifest records the D4 slot, D1 reference slot and canonical SHA-256 of that reference row. A reference row contributes no observation.

The D4 continuation is isolated in this directory. Its changes concern the sibling import path, the D4 slot prefix and the restriction to revocation. Resolution must select this continuation before D1 integration modules. The existing `ports` and `review` modules still come from D1 integration. The source entry `app/variants/integration/continuation.py` in the private NV1 freeze must identify the effective D4 continuation with SHA-256 `6d8e142321e4705ac881b0b1a7fd7213680c7b62455629e81c72d94f4ce668d8`. The control and response wire domains remain unchanged.

The ten rows of `nv1/frozen.json` under `slots` must use D4 identities in order. Each row has `uid_slot`, phase `functional`, variant `revoke`, engine `vllm` and four guarded lot entries. The freeze contains a `hashes` dictionary of relative POSIX paths and exact SHA-256 digests in `nv1/generated/`. Every listed file must be present. Every additional generated file except Python bytecode caches must be listed. The measured stack digest separately covers the same eight leaves as the NV1 generator. The public view gives both the number of generated files and the digest of the canonical hash dictionary. It does not expose a private source path. The historical transport archive digest is retained in the private freeze. Reconstructing the exact uploaded tar stream is outside this check.

Per trial, the private root contains the extensionless reservation and matching `.rc` and `.verified` records. The corresponding `.outcome` is under `nv1/`. The Pod directory indicated by the outcome contains the signed transaction, broker receipts and original report archive. Mixed D1 reservation records are rejected. The exporter checks one reservation and boot across the requested prefix, as well as fresh process and recipient identities.

## Reproduction

Run in this directory with Python 3.11 or later. The private replay and the synthetic tests require `cryptography`, the existing D1 integration sources and the A8 retirement module reused by A11. The public check uses the Python standard library alone.

```sh
python3 -B test_export.py
python3 -B export.py --root "$d" --out "$public" --count 1
python3 -B replay_public.py "$public"
```

Here `d` is the private D4 root containing the NV1 freeze, reservations and per-Pod folders. The output must be a new directory outside the private tree. Set the count to the number of consecutive verified trials, up to ten. Partial and failed archives stay private. Keep previous prefixes and never sum their counts.

The exporter checks D4 slots and generated NV1 source hashes without executing any controller from the archive. For every closed slot, it matches the reservation, return code, outcome, verification marker and signed transaction. It replays 11 Ed25519 commands, 13 recipient responses and four RSA-PSS possession proofs, then checks the archived broker challenges and replies. The first three batches must have distinct bound documents, wrapped-key deliveries, signed successful decryption receipts and thirty model outputs. The checkpoint follows the warm sentinel and the end of inference.

The conditional API request names the decision owner, UID and resource version observed immediately before deletion. Replay checks its response record, the final unpaginated absence readback, the guest acknowledgement and the signed fourth request. It separately records the preceding report's validity and compliance, the broker's decision, actual delivery and the absence of a fourth payload and decryption. A contrary grant remains visible as an unexpected grant. It cannot count as a confirmed refusal. The post-withdrawal protocol conveys status only. The model was finalized before the conditional deletion.

Retirement replay checks recorded report hashes and sequence, a live result boundary, continuity of identity and authorization, and two empty map reads. A checked archive receipt is evidence of the original verifier's decision. This replay cannot establish the provenance of the archived public points, reproduce the confidential platform attestation, inspect the wire outside the recorded transaction or independently recreate the original API connection. The API response body is represented by its recorded digest. No key material or workload text enters the public view.

## Timing limits

All exported durations are differences on the external controller's local monotonic clock. The third grant timestamp is the recorded end of the broker's positive response. The DELETE round trip includes the authenticated adapter invocation. Confirmation is the completion of the authoritative absence readback. The fourth-request timestamp is the broker's start of processing for the next challenge, and refusal is timed at the end of that broker call. The time from confirmation to refusal includes the intervening control steps and the proof exchange. It cannot identify when revocation became effective inside the system. One observed request after removal provides no sustained-denial window. No cross-host subtraction or absolute clock-error estimate is used.

The public tables retain slot identifiers, summary counts, timing differences and aggregate evidence commitments. Their checksums and arithmetic are reproducible without the private tree. Public replay has no direct access to the signed packets or source identities. Pin the export hashes independently. Synthetic tests use disposable software keys and artificial times and make no contribution to the hardware inventory.
