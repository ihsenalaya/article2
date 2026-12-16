# SC09 retry fixture scheduling

For this boot the first two retry diagnostics recorded no parent readiness conflict. The first successful plans concerned children. On the worker clock, the intervals between parent creation and those plans were approximately 1.135 and 1.129 seconds. Treating the phase modulo the one-second reconciliation cycle as a scheduling estimate, the displacement from the earlier successful parent challenge is 321 ms. This is a timing hypothesis for injection, not a reconstruction of a missing event. No absolute timestamps from distinct boots or hosts are differenced.

As in A3-02, the only intervention is a pre-creation scheduling hint on the pilot. The third diagnostic keeps 582 ms. If further diagnostics are needed, all remaining attempts (4–7) will use 261 ms. No change to a running Pod, the launcher, metadata patch window, 169 s delayed read, limits, agent, audit criteria or trial software. This is a targeted control with a deliberately selected phase. Retain the misses, report both phases and do not estimate conflict prevalence. Only raw evidence of conflict, later successful reconciliation, renewal and readback qualifies.

Reproduce with Python 3 and Go 1.27.5. Run from the repository root with the archived dependencies available locally.

```bash
d=$PWD/campaigns/r1-r2-cpu-v2-20261209/experiments/S/S00-R4-20261216-B
python3 -B "$d/phase2/derive.py" | diff -u "$d/phase2/phase.json" -
out=$(mktemp -d)
cd ebpf-agent
for version in tooling phase2
do
  GOPROXY=off go build -mod=readonly -trimpath -o "$out/$version" "$d/$version/metadata.go"
  sha256sum "$out/$version"
done
```

The first digest must match tooling/inputs.json and the second must match phase2/sha256.txt. The scheduling helper is excluded from all pilots and formal trials.
