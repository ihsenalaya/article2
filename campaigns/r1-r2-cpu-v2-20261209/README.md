# RuntimeGuard R1/R2 CPU revision

**Status: incomplete.** This directory contains historical reanalysis, implementation changes, local validation and Azure hardware qualification. The common pilot and experimental freeze remain open. Formal repetitions completed remain zero. The public Zenodo v1.0.0 baseline is git commit `bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4`, DOI `10.5281/zenodo.22945789`.

- [Original V2 roadmap](protocol/roadmap-v2-original.md), [experiment matrix](protocol/experiment-matrix.csv), [reviewer matrix](protocol/reviewer-matrix.csv), [provenance](protocol/provenance.json).
- [Pre-freeze review](protocol/freeze-candidate.md), [candidate inventory and evidence hashes](protocol/freeze-candidate.json).
- [Historical reanalysis and data dictionary](historical/README.md), [historical figure PDF](historical/historical-a3-e4.pdf), [PNG](historical/historical-a3-e4.png).
- [Local validation record](local/README.md), [follow-up tooling and checks](local/continuation/README.md), [paced workload validation](local/paced-workload/README.md), [short orchestration and replay on kind](local/orchestration/README.md), [Azure preflight](azure/README.md), [Azure hardware qualification](azure/qualification-20261209/README.md), [missing results by block](formal/STATUS.md).
- [Historical manuscript insert and response notes](manuscript/revision-notes.md). The revised manuscript source and original reviewer wording were unavailable in the searched workspace.

## Reproduction of completed work

Run from the root of `article2`. Historical inputs are verified byte for byte against the reference Git object by the reanalysis script. Python 3.10.12, matplotlib 3.10.9 and PyYAML 5.4.1 were used. The history script itself uses only the Python standard library.

```sh
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/reanalyze_history.py
python3 campaigns/r1-r2-cpu-v2-20261209/scripts/figure_history.py
(cd campaigns/r1-r2-cpu-v2-20261209 && sha256sum -c SHA256SUMS)
```

The checksum file covers the published snapshot. Run checksum verification before any regeneration or new local validation. JSON and CSV keep missing observations distinct from measured zeros. Do not copy local evidence, cost estimates or historical rows into the formal results directory.
