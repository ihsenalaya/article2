# E10 D1 | Hardware evidence and open cases

## Measured supplement

The dedicated confidential H100 guest produced 1,000 P-256 signatures over unique challenges after the authorized device control and cleanup. Median signing time was 1.609 ms, p95 was 1.674 ms and p99 was 1.859 ms. The full sequence spanned 1.627 s on the guest monotonic clock. These observations measure the signing operation alone. They exclude inference, network transfer and key delivery.

The [public transcript](../../experiments/HCPU/E10-live-20261218-D1/vtpm-cost/) includes relative times, digests and signatures. Replay with `python3 -B plan/collect.py replay ../../experiments/HCPU/E10-live-20261218-D1/vtpm-cost` from the D1 protocol directory. Checking the link to the certified vTPM object, the private enrollment and the derivation of the signed digest requires the private archive.

## Incomplete initial handoff

The [first device controls](../../experiments/HCPU/E10-live-20261218-D1/controls-01.json) showed a successful open with a grant and EPERM without the target permission. The respective post-open T reports were valid and compliant, and valid with a violation. Each Pod was removed and two empty table reads were recorded. Both last reports still indicated authorization. No terminal revocation report was observed. Absence of that report does not establish that the policy remained effective after removal.

D1-F-valid-01 was reserved but failed the device evidence precondition before Pod creation. It is permanently consumed. The follow-up qualification keeps each new device probe alive after D deletion while polling for an actual signed revocation before Pod removal. The model workload, policy, evidence checks, authorization rules and budget remain unchanged. The new start has a distinct identifier. Both control pairs are retained outside formal model counts.
