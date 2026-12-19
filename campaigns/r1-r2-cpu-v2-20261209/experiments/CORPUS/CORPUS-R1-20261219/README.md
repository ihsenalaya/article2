# CORPUS • Operation families in three public catalogs

**R1.4 E1 · 19 December 2026 · Independent reconstruction completed offline**

We found at least one of the three target operations in **5 of 5 KubeArmor entries**, **11 of 14 Tetragon use cases** and **21 of 25 Falco rules**. The catalogs describe different populations. Each has its own denominator. The scope was fixed in the [registered plan](PLAN.md) before counting.

| Catalog and unit | Units | Execution | File | Network | Mixed | Other | Indeterminate | Any target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| KubeArmor named metadata entry | 5 | 2 | 3 | 0 | 0 | 0 | 0 | 5/5 (100%) |
| Tetragon observability use case | 14 | 6 | 3 | 2 | 0 | 3 | 0 | 11/14 (78.6%) |
| Falco stable rule | 25 | 11 | 7 | 3 | 0 | 4 | 0 | 21/25 (84.0%) |

No registered unit was omitted. A mixed unit would require at least two positive target families among execution, file and network. A program name used only to describe the context of a connection does not add an execution target. Other events are retained in the denominator. The mixed-operation count is distinct from the number of rules that use several path forms.

## What was counted

- **[KubeArmor](https://github.com/kubearmor/policy-templates/blob/38005efe72fc72a7bfbe806cedd18cd2b3d681d3/metadata.yaml)** has five named entries in this metadata index, four inline and one linked to a separate specification. Applicability preconditions are excluded from target classification. This is a small index within the repository.
- **[Tetragon](https://github.com/cilium/tetragon/blob/33d1104e370d16ba00654ed3d09e98c0848907d3/docs/content/en/docs/policy-library/observability/_index.md)** has 14 anchored cases. Six cover built-in observations. The other eight refer to six unique YAML files. References were resolved at the pinned revision. Three distinct use cases share one file. Each index reference and its section count once together.
- **[Falco](https://github.com/falcosecurity/rules/blob/e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428/rules/falco_rules.yaml)** has 25 named rules in the stable file. All were enabled, 24 by default and one explicitly. Supporting declarations comprise 88 macros, 49 lists and two version directives. The enabled denominator is 25. The disabled denominator is zero, so its percentage is undefined.

## Target paths

Counts are units per form. A rule with repeated literal paths counts once under exact. A directory selector counts under prefix. Unspecified includes basename-only and event-only selection. Other includes substring and suffix tests. With multiple forms a row's category counts may exceed its denominator.

| Catalog | Target | Units | Exact | Prefix | Glob | Other form | Unspecified | Multiple forms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| KubeArmor | Execution | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| KubeArmor | File | 3 | 0 | 3 | 0 | 0 | 0 | 0 |
| Tetragon | Execution | 6 | 0 | 0 | 0 | 1 | 5 | 0 |
| Tetragon | File | 3 | 0 | 1 | 0 | 0 | 2 | 0 |
| Falco | Execution | 11 | 0 | 1 | 0 | 0 | 10 | 0 |
| Falco | File | 7 | 4 | 4 | 1 | 2 | 0 | 3 |

## Suggested wording for R1.4

> We selected program execution, file operations and network activity because they recur in public policy and observation catalogs. Under a target-based classification, at least one family occurred in 5/5 KubeArmor metadata entries, 11/14 Tetragon observability cases and 21/25 stable Falco rules. Execution and file targets appeared in all three catalogs. Explicit network targets appeared in two. These descriptive counts motivate the operation families in our controlled evaluation. They do not estimate production event frequency or the fraction of complete policies that RuntimeGuard can enforce.

The [original archive](SOURCES.md) for the 14 December V4 analysis was unavailable. The [comparison table](results/comparison.csv) leaves each original denominator and numerical difference unavailable. This is an independently specified reconstruction. No unpublished V4 number is credited or inferred.

## Records and reproduction

[Units and rationales](results/units.csv) · [Counts and activation](results/counts.csv) · [Disjoint combinations](results/combinations.csv) · [Path forms](results/paths.csv) · [Exclusions](results/exclusions.csv) · [Source hashes and links](results/sources.csv)

The [KubeArmor parser](kubearmor.py) reads structured selectors. The [Tetragon](tetragon.py) and [Falco](falco.py) label tables encode a manual reading of the pinned documents. Hashes, rule lines, section anchors and referenced declarations are checked before applying labels. Reproduction checks the reviewed classification. It is not a second human annotation.

Use Python 3.12 with PyYAML 6.0.3 and Git. From this directory, choose a new local destination for the ten public source files. The first command retrieves pinned Git objects without checking out or executing any project code. The other commands are offline.

```sh
python3 -B fetch.py /tmp/corpus-snapshots
sh run.sh /tmp/corpus-snapshots
python3 -B test_corpus.py
```

For existing local clones named `policy-templates`, `tetragon` and `rules` with the required objects, add `--cache /path/to/clones` to the first command. The cache option requires Git with `--no-lazy-fetch` support. On Windows run `python -B run.py SNAPSHOTS` and `python -B verify.py` instead of the shell wrapper. Use `run.py SNAPSHOTS --out NEW_DIRECTORY` to generate fresh tables without replacing the originals. The independent count check reads individual rows, reconciles each partition and validates [checksums](SHA256SUMS).
