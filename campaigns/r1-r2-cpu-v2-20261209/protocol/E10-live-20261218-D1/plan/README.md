# D1 allocation, accounting and offline replay

This directory contains an allocation and diagnostic tools. None of its files grants access, starts a machine, issues credentials or establishes that measurements occurred. Keep the controller, unredacted bundles, clock origins, private enrollment profiles, workload texts, delivery keys and reservation journals outside public exports.

## Allocation

The canonical bytes of `frozen.json` have SHA-256 `7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c`. The design pins C1's literal order, ten source batches, the model revision and the historical A11 event summary. The order of independent families in this inventory gives them identifiers. Within each phase the cost-arm order is binding.

| Scope | Unit | Target |
| --- | --- | ---: |
| Valid session | fresh enrollment and ten successful deliveries | 10 |
| Binding mutations | sixteen distinct variants, ten trials per variant | 160 |
| GPU permissions | two permission states, ten trials per state | 20 |
| Network violation | separate session, lot-four request and counterfactual | 10 |
| Revocation | separate session with withdrawal after lot three | 10 |
| Recreated Pod | original and replacement identity per trial | 10 |
| Report quality | two variants, ten trials per variant | 20 |
| Pilot cost | 2 paired batches × 10 matched documents | 20 pairs |
| Main cost | 3 repeats × 10 paired batches × 10 matched documents | 300 pairs |
| Signature supplement | unique domain-separated challenge | 1,000 |

There are 240 functional trials, 64 arms across the two cost phases, and 1,000 challenge slots. A request to release one test key covers ten classifications. The main cost sample comprises 60 key deliveries and 600 classifications, each with a document-level counterpart in the other arm. The pilot contributes four separate deliveries and 40 classifications. Treat every fresh reservation as consumed once. Keep each lost or adverse attempt, including any interrupted challenge stream.

The D1 positive path can account for ten valid sessions, pilot and main cost, and the supplement. Its coverage ceiling is **10 of the 240 functional trials**. Other families need their own evidence. Reports of successful classification or a signature count cannot fill those cells. Every software test below contributes zero hardware trials.

## Timing assumptions and feasibility

A11's UTC event labels give 324 s from reservation to verified cache, 130 s for one protected vLLM lifecycle including four sentinel prompts, and approximately 35–36 s per device-control path. These observations contain no E10 release timing. The 130 s includes more than model loading.

Preserving the frozen pairs while requiring a fresh cycle at the first repeated batch gives one pilot cycle and seven main cycles. The following lists give their paired-batch orders.

```text
pilot [2,1]
main  [10,6,5,2] [6,4,3,8,7,1] [3,10,4,2,9] [2,9,8,1]
      [1,10,8,3,7] [7,6,4,5,9] [5]
```

A single warm engine serves both arms within a cycle. These eight cycles avoid 56 separate lifecycle starts relative to one start per arm. Restarting at a repeated lot preserves the existing one-use broker scope. The ten valid sessions still require fresh identities. A simple sensitivity calculation charges 18 × 130 s for these positive paths, 324 s for initial preparation, 71 s for two device controls and 900 s for exit. This leaves 7,165 s within 10,800 s for all other activities, including actual E10 work. This illustration gives no completion forecast. Ten permission-allowed inference sessions, ten violations and ten withdrawals could consume another 3,900 s just in comparable lifecycles. Recreated identities, negative tests, verification, key releases, queued work, exports and incidents consume additional time. No unmeasured duration should be treated as zero. Use actual pilot throughput before scheduling another indivisible unit.

## Preflight and journal

`schedule.validate_plan` regenerates the canonical design and validates the input hashes, corpus IDs, uniqueness, per-lot order balance and pilot separation. Newline-free canonical bytes avoid shell-dependent line endings.

```sh
python3 -B -c 'from schedule import *; print(validate_plan(build_plan())); assert artifact("frozen.json")==validate_plan(build_plan())'
```

`schedule.Ledger` is a private reference implementation for a serial pass through the inventory. It models one owner, one persistent SQLite database on a local filesystem, one absolute start and one boot ID. `create` accepts explicit reservation, clock and cost terms. `qualify` records hashes of independently reviewed gates. `reserve` commits one unique nonce before an action. Its time bound must cover the remaining indivisible unit and export, including the partner. `finish` records the raw evidence hash before moving on. An unresolved row survives reopening and blocks a replacement. A complete adverse outcome is retained. An incident, hold, unconfirmed block or late completion prevents further starts. `checkpoint` takes the current snapshot, a distinct commit and a receipt already verified against recovered contents by the external publisher. The journal cannot authenticate a remote server itself.

The earlier of the duration and monetary deadlines applies. The larger of elapsed UTC and same-host boottime, with a persistent high-water mark, protects the remaining 900 s exit reserve. The export target is 3,000 s and the hard interval 3,600 s. This journal does not operate a shutdown service. Never open a second journal to control an existing run. In a controller using independently recorded cycle reservations, rely on its actual exclusive files, verified receipts and challenge ledger. The supplemental challenge set can be committed and used as a single stream after retirement of the device-grant Pod.

## Signature supplement

The Linux tool consumes a distinct root-only profile containing the purpose `E10-vTPM-supplement`, an expiration at most 300 s away, the precommitted plan SHA-256 and a previously verified TPM pin. It opens the existing signer, checks the uncompressed certified P-256 point and accepts only its own domain and exactly 1,000 unique 32-byte nonces. The benchmark cannot issue a grant or sign an arbitrary T payload. The stream records the digest, canonical ECDSA signature, index and two local monotonic timestamps. The timed operation includes the PCR-policy session, the sign command, built-in verification and TPM session close. Disk writes, nonce creation and digest preparation are outside the measured interval. The signatures cover the planned challenge. The timing metadata is a collector observation.

The private verifier recomputes every digest using the verified key name and trust binding. The public view keeps the public P-256 point, ephemeral nonces, digests, signatures, relative timestamps and commitments. It removes the key name, trust binding, host identifiers, handles, grants and absolute times. A repeated public point permits correlation of signatures from that key. Public readers can verify all signatures over the published digests and audit timing arithmetic. Recomputing the digests from the nonces, checking TPM certification and verifying caller identity require the private evidence. The publication commit must independently pin the checksums.

## Cost endpoints

The exporter verifies every indexed Ed25519 command, RSA-PSS recipient proof and signed response, the terminal response chain, broker request/response matching, frozen document IDs and ordering, classification tokens and non-reuse. Both arms require actual wrapped test keys and signed decryption receipts. Only the guarded arm requires a verified report. The live policy checks, attestation, retirement evidence and native verifier remain separate requirements. Public exports identify documents by batch and ordinal and include bounded token counts and numeric classification tokens. No complaint text, ciphertext, keys, identifying machine information or absolute clock origin is copied.

The document endpoint is time spent on a single classification on the guest. The release endpoint is the controller's broker call including recipient proof, once per batch. Completion includes the controller's observation delay until the delivery task has finished. The decryption and consumption endpoints use guest-local times. Do not equate any of these with pure transport or kernel time. Differences are guard minus control. Discordant outputs are counted. The pilot remains separate. Only a complete main inventory gets a percentile interval using 10,000 resamples of the ten whole batches with seed 60001, ordered draws 250 and 9,750. The relative half-width is divided by the control mean. The 1% goal is a precision objective.

The clock exporter records four brackets per available stage and retains the observed guest-clock resolution. A returned UTC reading falls within the controller's before/after UTC bracket under the stated stable-clock assumption. Half the bracket width bounds a midpoint estimate at that sample. Long network paths can make this bound wide. Trials between probes have no automatic interhost error bound. No interval subtracts monotonic readings across hosts.

## Reproduction

Run in this directory with Python 3.11 or newer, `cryptography`, and Go 1.25 with cached module dependencies. The fixtures use disposable keys, synthetic inputs and synthetic timing. The cost tests additionally import the D1 workload and relay modules from `../app`. The source for the signer is resolved by the module's local replacements.

```sh
python3 -B -m unittest -v test_schedule test_cost test_clock_spans test_collect
python3 -B measure/test_validate.py
(cd measure && GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -p 1 -o "${TMPDIR:-/tmp}/rg-vtpm-cost" .)
```

Run the following private exports only for available evidence. Each output directory must be new. A closed prefix of cycles can be exported without claiming the rest. The signature tool requires all 1,000 records. Preserve partial records privately after any interruption.

```sh
python3 -B collect.py export "$d/vtpm-cost" "$out/vtpm-cost"
python3 -B clock_spans.py export "$d" "$out/clocks"
python3 -B cost.py from-run valid "$d" "$out/valid"
python3 -B cost.py from-run pilot "$d" "$out/pilot"
python3 -B cost.py from-run main "$d" "$out/main"
```

For offline public replay, use each exported directory separately.

```sh
python3 -B collect.py replay "$out/vtpm-cost"
python3 -B clock_spans.py replay "$out/clocks"
python3 -B cost.py replay "$out/valid"
python3 -B cost.py replay "$out/pilot"
python3 -B cost.py replay "$out/main"
```
