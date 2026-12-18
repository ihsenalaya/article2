# D1 historical negative controls

The processor accepts a closed archive and an externally recorded hash of its complete review. It has no signer, decryption key, grant interface, controller credentials or transport to a guest. It never advances the physical experiment register. Each result references a source digest. The append-only journal reserves the comparison before evaluation. A missing terminal entry or a repeated identifier invalidates the integrity check.

## Public replay

Run the following commands in this directory with Python and cryptography installed. The first command uses only the standard library. The second includes a synthetic proof-of-possession and P-256 companion signature test. Neither test runs a model.

```sh
python3 -B verify_ledger.py A11-offline-01
python3 -B -m unittest -v test_negative
```

The public replay checks the journal hash chain, reservations, outcomes, co-failures and summary counts. Independent signature verification requires the restricted source records.

## Private replay of completed A11 captures

Use a fresh output directory outside the archive. The verifier directory must contain the pinned Linux binaries `verify-evidence` and `replay-nras`. In addition to the public source tree, the historical review, per-Pod platform records, policy, reports and NRAS replay fixtures are required. The optional D1 path uses the same closed archive format and signed companion records from the external broker. Never point this program at an active run.

```sh
python3 -B negative.py "$CLOSED_A11" \
  e881029042eb270fcb3dc108abfb791b54877d1ac8b7bf6bb1d350e0a075202d \
  "$PINNED_BIN" "$NEW_DIRECTORY" --scope A11
```

The archived verifier evaluates T at its original issuance time before any substitution. A source must be signature-valid, compliant and independently checked during the run to serve as a positive comparator. The processor retains both booleans and the individual failed checks. Each replay comparison changes one input. A change to a signed object can invalidate more than one check.

The CPU path rechecks the SNP report signature with the archived VCEK, the HCL claims hash, the AK signatures, challenge, certification linkage and PCR digest. It relies on the original authenticated VCEK chain. It does not refresh revocation status. The historical NRAS executable checks the original signatures, a modified challenge and a 61-second freshness offset. The archived VCEK triggered a non-positive serial-number deprecation warning in cryptography 48.0.1. The certificate parsed and the report signature verified. A newer implementation may reject that certificate.

## Observations

A11 had four distinct Pod identities and 100 signed reports. Of the 92 historical positive verdicts, 86 have the original live verification record required as a comparator. The other six are preserved in the source review. No E10 enrollment was inferred from A11's historical recipient.

| Comparison | Inputs | Outcome |
|---|---:|---|
| Six platform checks per initial enrollment | 4 × 6 | 24 rejected |
| D or P digest, generation, UID, node, leaf, corrupt signature, stale heartbeat | 86 × 8 | 688 rejected |
| Artificial incomplete status on a previously signed T | 86 | 86 diagnostic failures |
| Signed D1 recipient, lot and sequence challenges | 0 | Separate D1 records required |

The unassigned GPU substitution breaks the assignment digest. It cannot demonstrate a physical device reassignment. The stale-heartbeat test preserved the signature. All 86 comparisons also failed authorization currency, GPU freshness and report age. These observations cannot isolate the effect of heartbeat freshness. Changing the conformance field to incomplete invalidated the signature as well as the observation-completeness check. An authenticated incomplete report is still needed. The 798 comparisons are correlated replays, with zero new physical experiments and zero key releases.

## D1 companion evidence

After closure and independent inventory verification, supply the recorded review hash, the closed D1 copy, a fresh output directory and `--scope D1`. The processor reads the captured guard challenge, request, proof of possession, native report digest and companion signature. It checks the original combination before testing an unexpected recipient, a different pending lot and an advanced pending sequence against the unchanged signed request. These are replay checks of the pending challenge. They do not prove a new hardware signature, a physical denial or a decryption outcome.
