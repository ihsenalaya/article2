# E10 · H100 results through D12

Three separate endpoints were evaluated on the confidential H100. D3 and D4 used Qwen2.5-7B-Instruct with vLLM. D2D measured new opens of the assigned GPU device in enforce mode. The device test did not invoke the model. The remainder of E10 is open.

| Endpoint | Verified observations | Recorded effects | Verified reports |
| --- | ---: | --- | ---: |
| D3 · authorized inference | 10/10 | 100 batch keys granted, 1,000 classifications | 708 |
| D4 · deletion of the decision after batch 3 | 10/10 | 300 classifications before deletion. All ten fourth requests denied with `D.revoked`. No fourth key or fourth-batch decryption. | 530 |
| D2D · GPU opens during D12 | 20/20 | 10/10 authorized opens succeeded and 10/10 withheld opens returned attributed `EPERM` | 141 |

## Denominators and interruptions

The [D3 and D4 record](inference.json) covers 21 attempts for 20 evaluable sessions. D8 supplied the first five D3 sessions. D8/06 produced outputs, but was held during verification of report 56. This attempt remains in the history. The file timestamp preceded the reported issue time by 26.922 ms. A clock boundary is a possible explanation. The original detailed verifier error was unavailable. No D8/06 outputs are counted. The [incident record](provenance.json) also preserves the D9 runtime-handler mismatch, which prevented a model start.

D10 supplied a separately identified 06-R1, then 07–10, then all ten D4 trials. The D8 and D10 boots and receipt timing differ. These are two acquisition segments. The earlier eight-session series remains separate. Report compliance and the continued validity of D were assessed separately. A signed report could still be compliant when the broker denied a request because D had been revoked. A single observed denial at batch four cannot establish sustained denial over time.

The [D2D inventory](gpu.json) contains twenty new Pods on one boot. The two preliminary controls and their 15 reports are excluded. The six historical D2C openings and its interrupted seventh attempt were kept separate. The primary evidence is the return of a new open, the matching enforcing device event and a bound report. Denial requires the attributed event, `EPERM` and the noncompliant report. This endpoint does not measure revocation of an already open handle or interruption of an ongoing CUDA computation.

## Closure and replay

The [closure record](gpu-closure.json) reports successful retirement, operator restoration and `PowerState/deallocated`. The D12 controller measured 1,479.35 seconds from reservation to confirmed deallocation, including startup and shutdown. Its compute estimate was USD 2.8683. This is a runtime estimate, not an invoice.

Run the [public verification procedure](../../../protocol/E10-20261218-D12/README.md) from the repository root. Full signed reports, identity data, application inputs, keys, raw control-plane records and cloud access details remain private. Public checks reproduce counts and consistency of the projections. They cannot independently reverify the confidential platform or original signatures. The publication commit identifies this export. The measurement inputs are identified by their separate frozen and asset hashes.

The network series remains at 0/10 hardware trials in this release. The offline checks do not contribute observations.
