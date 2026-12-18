# A4 · H100 device-access results

**The final paired control passed.** The positive and negative probes opened the same targeted device under different signed permissions. No model was executed. H0 inference and E10 each have zero observations from this session.

| Collector | Control | Open result | Live T checks | Last two table inventories |
|---|---|---|---:|---|
| Initial | grant-f9eaf9 | Success | 3/6 | Empty |
| Early | grant-bf1e75 | Success | 6/6 | Empty |
| Early | withhold-a72591 | EPERM | 6/7 | Empty |
| Batch | grant-f1f291 | Success | 6/6 | Empty |
| Batch | withhold-cfbc4e | EPERM | 5/5 | Empty |

Five Pods were created. Every issued sequence through the observed final API tip was recovered. Of 30 archived reports, all 30 passed the cryptographic signature check at issuance, 29 passed the full verifier at issuance, and 26 have successful live validity receipts. A valid violation is retained as noncompliant. Only the final two rows form the matched pair under the final collector.

The initial grant sampled sequences 1 and 3. Sequence 2 was captured by the new agent and verified. Later collection failed at sequence 4. A replay at the recorded receipt time failed authorization currency. The remaining bytes were recovered for forensics. The initial post-removal read still contained two deny configurations, followed by two empty reads. The early negative probe produced a valid, signed violation at sequence 4. Its final sequence 7 reported unknown authorization at the end of the short permit interval. The verifier rejected that state. All four tables were subsequently checked twice. Both incidents remain in the projection and neither run was relabelled.

In the batch pair, the grant on cgroup 14367 returned a file descriptor. The denied open on cgroup 15091 returned EPERM with an attributable LSM event and signed violation. Both post-effect reports were sequence 3. Both intervening sequence 2 reports passed live verification. All 11 reports passed live validity checks. Grant sequence 6 was revoked during removal and could not authorize access. No agent restart occurred during the controls. Execution, file, network and configuration tables were empty after each removal and at closure.

The dedicated H100 was confirmed deallocated on 18 December 2026 at 05:25:17 UTC. Reservation through first confirmation took 569.88 seconds. At the recorded Linux compute price of USD 6.98 per hour, estimated compute was USD 1.1049 within the USD 9 and 60 minute limits. This estimate excludes persistent charges and is not an invoice.

See [protocol and replay](../../../protocol/H100-device-20261218-A4/README.md) and [the redacted per-report and per-Pod projection](projection.json). These device controls do not establish protected model startup, token accuracy, revocation of a previously opened descriptor or end-to-end key release.
