# S00-R1-20261216 · Startup qualification in progress

The author accepted T and approved the [S plan](../../../protocol/S00-R1-20261216/README.md) for three CPU VMs with a 180 minute cap including deallocation. No formal run is eligible before qualification. The repository records each commissioning attempt separately. Time and identity controls use TQ1 and a public-only verifier. The pilot observes the two TCP endpoints independently.

- Pilot 01 stopped before Pod creation on a duplicate local argument.
- Pilot 02 established provisional enforcement. The application could not start because runc needed to reopen /dev/null. The signed fixture now explicitly permits that file in both versions. The target ports are unchanged. A missing import in local error handling was fixed.
- Pilot 03 recorded seven interrupted calls on the permitted port, all retained. Subsequent probe processes use the same Go setting in both arms to suppress asynchronous preemption. The causal contribution of the Go scheduler is unconfirmed.
- Pilots 04 and 05 cover the revised S2 and S1 respectively. The signed external appraisals and timing anchors are included.

The public trace views exclude unrelated syscalls and process memory addresses. Original private trace hashes and the exact prefiltering manifests, when present, are retained. The encrypted signed placement tokens remain separate. The issuer, detached signature verification and policy binding must be checked before interpreting results.
