# RuntimeGuard E10 public receipt analysis

A repeated export of an earlier prefix contributes no additional measurements. The same batch and document positions identify the paired workloads. Guarded minus control times are positive when the guarded arm takes longer.

| Phase | Observed | Target | Unit | Classified inputs | Key deliveries |
| --- | ---: | ---: | --- | ---: | ---: |
| valid | 2 | 10 | session | 200 | 20 |
| pilot | 20 | 20 | document pair | 40 | 4 |
| main | 300 | 300 | document pair | 600 | 60 |

**Coverage.** Each tile records one ten-document delivery for the valid-session series, or two matched ten-document deliveries for the cost arms. An unfilled tile represents a position absent from the supplied views. The two pilot batches remain separate from the main estimate.

**Paired effects by lot.** Each mark is one guarded-minus-control difference, expressed in milliseconds. Classification is measured per document. Release and completion are measured once per batch. A diamond represents the arithmetic mean within a lot. Horizontal scales differ by endpoint.

**Mean effects.** The point estimates weight all ten complete lots equally. Percentile 95% intervals use ordered draws 250 and 9,750 of 10,000 resamples of ten whole lots with replacement and seed 60001. All repeats and document positions travel together. The precision measure is half the interval width divided by the control mean. The 1% criterion concerns precision and cannot establish equivalence.

Timing uses local monotonic clocks. Classification and decryption are timed on the guest. Controller release includes the proof of possession. Completion includes the wait until the controller observed delivery. These durations overlap and must not be added. Neither absolute timing uncertainty nor cross-host latency is identified by these files. Discordance counts compare output token IDs. The signed records, physical assignment, raw inputs, release transactions and attestation remain private checks. These views cannot qualify the hardware or establish full functional coverage.
