# RuntimeGuard E10 public receipt analysis

A repeated export of an earlier prefix contributes no additional measurements. The same batch and document positions identify the paired workloads. Guarded minus control times are positive when the guarded arm takes longer.

| Phase | Observed | Target | Unit | Classified inputs | Key deliveries |
| --- | ---: | ---: | --- | ---: | ---: |
| valid | 8 | 10 | session | 800 | 80 |
| pilot | 0 | 20 | document pair | 0 | 0 |
| main | 0 | 300 | document pair | 0 | 0 |

**Coverage.** Each tile records one ten-document delivery for the valid-session series, or two matched ten-document deliveries for the cost arms. An unfilled tile represents a position absent from the supplied views. The two pilot batches remain separate from the main estimate.

Timing uses local monotonic clocks. Classification and decryption are timed on the guest. Controller release includes the proof of possession. Completion includes the wait until the controller observed delivery. These durations overlap and must not be added. Neither absolute timing uncertainty nor cross-host latency is identified by these files. Discordance counts compare output token IDs. The signed records, physical assignment, raw inputs, release transactions and attestation remain private checks. These views cannot qualify the hardware or establish full functional coverage.
