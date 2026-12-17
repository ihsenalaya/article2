# RuntimeGuard | HCPU-R1-20261217

**Local software rehearsal complete. H0 and E10 remain unqualified.** This report contains no hardware measurements and grants no infrastructure permissions.

[Reproduction commands](../../../protocol/HCPU-R1-20261217/README.md) · [Methods and incidents](METHODS.md) · [Hardware handover](HARDWARE.md) · [Summary](../../../experiments/HCPU/HCPU-R1-20261217/summary.json) · [Proposed matrix](../../../experiments/HCPU/HCPU-R1-20261217/proposed-plan.json) · [Checksums](SHA256SUMS)

## Final independent kind run

The local acquisition from reservation to the last recreated-Pod record took 208.8 seconds, excluding cluster setup, recovery controls and teardown. This duration cannot predict GPU run time. The primary evidence directory is [kind](../../../experiments/HCPU/HCPU-R1-20261217/kind). The four earlier development runs are preserved under [diagnostics](../../../experiments/HCPU/HCPU-R1-20261217/diagnostics) and contribute no additional observations.

| Control | Observed outcome | Evidence and qualification limit |
|---|---|---|
| Functional matrix | 240/240 expected software outcomes, seven families, 24 variants, ten trials each | [Variants](../../../experiments/HCPU/HCPU-R1-20261217/variants.csv). Explicit software substitutes for hardware claims. |
| Key decisions | 434 matched decisions, 224 grants and 210 rejections | work.jsonl, verifier.jsonl and kbs.jsonl. Decision counts and trial counts differ. Only requested batches are processed. |
| Violation and revocation | 10/10 fourth-key refusals for each condition after three grants | Each violation retained its no-release counterfactual. No claim of production propagation delay. |
| Marker witness | 20 positive receipts and 10 negative lookups across ten bracketed network cases | witness.jsonl and child traces. EPERM was induced by a local seccomp fixture. |
| Device permission | 10/10 dummy opens and 10/10 expected EPERM outcomes | No NVIDIA device was opened. |
| Recreated workload | 10/10 fresh UIDs caused rejection of the old request | issued-*.json and recreate-*.json. Issuance to receipt took 6.556 to 10.688 s under an unchanged 15 s ceiling. |
| Client loss | Exactly one extra decision, replay and session reuse rejected, client outcome unknown | resilience.json. No inferred decryption. Excluded from the 434 decisions. |
| Cost pipeline | 20 pilot pairs, 300 main document pairs, 600 main requests | [Pairs](../../../experiments/HCPU/HCPU-R1-20261217/pairs.csv). The per-document classifier is a deterministic CPU fixture. |
| Signatures | 1,000 distinct verified software signatures, median 126,108 ns | No vTPM signatures. |
| Native verifier | Signed test evidence accepted. A changed UID failed signature and identity checks, despite a true authorization flag. | [Go check](../../../experiments/HCPU/HCPU-R1-20261217/native.json). Require both flags. The three Go packages also passed their tests. |
| Data and tokenizer | 100/100 matching CFPB products. 97 to 797 input tokens per document. Single-token labels A, B and C. | [Tokenizer](../../../experiments/HCPU/HCPU-R1-20261217/tokenizer.json). No inference. No test of accuracy. |
| Local teardown | Zero reported container restarts. The named kind cluster was removed. | final-pods.json and closure.json. No remote resource status was checked. |

![Number of software trials with the specified outcome in each family](coverage.svg)

**Figure 1.** Counts of local trials with the specified outcome by family, including intended negative outcomes. Bar length represents trial count. The denominator is ten trials per software variant. No bar represents hardware validation. [PDF](coverage.pdf)

The keyword-only mean paired difference was −174 ns per request, with a whole-batch bootstrap interval of −2,105 to +2,023 ns. The interval includes zero. Its half-width exceeds 1% of the 13,622 ns control mean. This is a pipeline diagnostic. It does not answer the E10 cost question.

## Decisions for the next operator

Keep hardware work on hold. The remaining risks are enumerated in [HARDWARE.md](HARDWARE.md). An actual hardware run requires verified weights and engine images, independently verified boot and device allocation, a certified report key, production enforcement, a private persistent key service, a tested independent shutdown path and separate authority. No combination of local successes substitutes for these prerequisites.
