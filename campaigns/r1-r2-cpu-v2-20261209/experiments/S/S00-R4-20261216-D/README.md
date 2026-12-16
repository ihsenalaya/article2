# RuntimeGuard S · R4-D · stopped at pre-enrollment

This reservation was dispatched and enrolled, then stopped during pre-enrollment of the original agent before any control, pilot or formal start. The first read of the worker maps ran while the LSM programs were still linking after the boot. The retry meant for that state never matched, because the reader runs from standard input and its traceback has no source text. See [incident](incident.json). The four VM were restored and deallocated. No attempt is pooled into the successor R4-E, which retries this transient state.

[Protocol](../../../protocol/S00-R4-20261216-D/README.md) · [Roster](../../../protocol/S00-R4-20261216-D/slots.csv) · [Previous admission incident](../S00-R4-20261216-B/incident.json) · [Cancelled predecessor](../S00-R4-20261216-C/README.md)

No earlier pilot, diagnostic or trial contributes to this roster. Each new namespace must have a default ServiceAccount. The launcher additionally requires the namespace CA. Read-only checks precede the single creation request for each Pod. The API objects and their resource versions are recorded without certificates or credentials. Application timing starts in the observed workload, independently of namespace preparation.

## Qualification only

For the isolated cleanup checks, the diagnostic client waits until the specified millisecond of the pilot second before creating a disposable Pod. The disappearance request uses 582 ms. The retry hint is calculated from the first successful plan for the disappearance Pod and its parent creation on the same worker using [dispatch.py](tooling/dispatch.py). Add the measured interval in rounded milliseconds to 582, subtract 455 and reduce modulo 1,000. The target lies between the successful historical 453 and 459 ms parent opportunities. The apparent one-second cycle is a scheduling hypothesis. No timestamp from a different host enters that difference. No timestamp or execution delay is inferred from this scheduling hint. Retry challenges use the same computed hint for this boot. The public diagnostic includes dispatch.json. All attempts are retained. The control demonstrates a path, not its natural incidence. No such intervention occurs during the four excluded pilots or formal trials.

Reproduce the metadata helper using Go 1.27.5 from the repository root with the archived module dependencies available. Compare the output to tooling/inputs.json.

```bash
d=$PWD/campaigns/r1-r2-cpu-v2-20261209/experiments/S/S00-R4-20261216-D
out=$(mktemp -d)
cd ebpf-agent
GOPROXY=off go build -mod=readonly -trimpath -o "$out/metadata" "$d/tooling/metadata.go"
sha256sum "$out/metadata"
```

The guards use UTC and inclusive ticks on the same host. The five-second lease veto and the worker TQ1 budgets remain separate. The host release guard covers loss of the Linux subsystem. No protection against complete physical host failure is inferred. Images, workload, clock budgets and the denominator are unchanged. Raw signed credentials and the original unfiltered traces are kept in private custody.
