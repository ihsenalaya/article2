# CORPUS • R1.4 E1 independent reconstruction

**Protocol fixed on 19 December 2026 before tabulation.** The 14 December archive and its original classification and deduplication rules were unavailable. The [candidate pins](candidate_inputs.csv) are those identified in the earlier [source inventory](SOURCES.md). This is a separate, offline reconstruction. No V4 statistic is carried over. No workload, probe, VM or policy execution is part of this study.

## Units and inventory

Use only the three pinned entry points and their same-revision policy references. Validate the entry byte counts and SHA-256 digests. Preserve one stable source identifier and review rationale per unit. Count repeated references to the same unit once. Flag conflicts for review. Keep different catalog entries even when their selectors overlap. Do not combine source denominators.

- KubeArmor uses each named entry in metadata.yaml policyRules. Resolve any referenced specification at that commit. Count the operational target of the specification. Exclude applicability preconditions and fromSource as target operations.
- Tetragon uses one named, anchored observability use case per library entry, including documented built-in cases. Join the index and the corresponding sections by anchor. Headings, duplicate index links and examples for the same case do not create extra units. Use the documented event and the referenced policy where needed to disambiguate its target.
- Falco uses each named rule in the stable rules file. Include disabled rules and report the enabled subset separately. Default enabled where the setting is absent. Lists and macros provide context for classification and never count as additional rules. Exclude other rule packs.

## Coding

Code the positive target operation or operations of a unit. Execution means launching a program or an explicit process execution event. File means filesystem access, opening, reading, writing or changing a file or directory. Network means network communication or a socket operation. Process context, identity, ancestry, a command operand, tags and output fields alone do not add a target. A unit monitoring a command by name remains an execution target when files or network terms occur only as arguments. Inspect explicit event alternatives separately. Retain all other events in the source denominator. Code indeterminate when the event target cannot be established.

Assign each unit once to a disjoint combination of the three target classes, other or indeterminate. Count a mixed unit once in every relevant inclusive marginal. Report mixed units separately. Also report enabled counts for Falco and the membership of each category.

For execution and file targets, code each represented path form once per unit and class. Exact requires a complete literal path, prefix includes rooted directory specifications and explicit starts-with tests, glob requires explicit wildcard matching. A wildcard expression remains a glob even if it ends in a star. Other includes regular expressions and other explicit nonliteral path tests. Use unspecified when no target path form is given, including basename-only tests. Exclude illustrative paths, context-only paths and command arguments. Keep distinct forms within a unit and show overlaps. Do not treat these frequencies as the share of policies enforceable by RuntimeGuard.

## Checks and reporting

Retain the source manifest, scripts, unit table, exclusions, inclusive and disjoint counts, path frequencies and source-specific denominators. Check partitions, duplicates, coverage of inputs, per-class membership and output reproducibility. Identify discrepancies with V4 only where both the original numerator and denominator are available and verifiable. Mark any such comparison unavailable otherwise. The scope is a description of public catalogs, with no inference about production event frequencies.
