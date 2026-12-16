# S00-R3-20261216 · Offline candidate

**No allocation or publication authorized.** The roster contains 120 planned slots. Pilot and formal counts are both zero. This folder contains a protocol and tests. The scientific [review file](../../review/S/S00-R3-20261216/README.md) documents findings and unresolved gates.

- [Plan](manifest.json), [balanced roster](slots.csv), [budget](budget.json), [integrity list](SHA256SUMS)
- [Inventory of 149 calls](checks/adverse149.csv), [conflicts](checks/conflicts.csv), [parent intervals](checks/parent.csv), [historical S2 topology](checks/topology.csv)
- [Public reanalysis](checks/observations.jsonl), [historical SHA check](checks/invariants.json), [regressions](checks/regression.log), [build](checks/build.log)
- [Generator](prepare.py), [raw observations](facts.py), [linkage](linkage.py), [control protocol](qualification.py), [supervision](lifecycle.py), [independent veto](independent.py)

Run from a clean Linux checkout of the reviewed commit with the local patch applied. Use Python 3.10, Matplotlib 3.10.9, cryptography, GNU tools, Git history for both source commits and the v1.0.0 tag. The full command also requires Go 1.27.5, cached modules, a C compiler and all eight pre-existing local Docker tags. No images are pulled, pushed or started. The command without --all omits only the full binary rebuild and local Docker checks. Test artefacts go to new temporary directories.

~~~sh
bash campaigns/r1-r2-cpu-v2-20261209/protocol/S00-R3-20261216/run_checks.sh --all
~~~

The collection scripts are emitted into a temporary directory when testing. Only the diagnostic adapter may use stimulus.py. No live transports or credentials are bound by these commands. The complete historical adverse results and previous methods remain in their original folders. Neither the scientific manuscript nor any prior study is changed.
